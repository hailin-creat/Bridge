// bridge_instrument/bridge_pass.cpp
//
// LLVM legacy ModulePass that instruments every basic block with:
//   - bridge_check(bb_id)            at BB entry  (intra-BB integrity)
//   - bridge_transition(cur, target) before every INDIRECT branch / call
//                                     (forward-edge CFI; direct branches
//                                     are not instrumented because their
//                                     targets are encoded in instruction
//                                     bytes, already covered by bridge_check)
//
// Two side-tables are emitted for the Broker to consume at delivery time:
//   .bridge_table   — flat (bb_id, bb_addr) pairs (entry BB uses the function
//                     address; others use blockaddress)
//   .bridge_succ    — flat i32 array: [num_entries, succ_total_size,
//                     then per BB: bb_id, succ_count, succ_ids...]
//                     succ_list is populated only for BBs that contain an
//                     indirect branch/call (the only BBs where CFI matters);
//                     for all other BBs succ_count is 0.
//
// At runtime, bridge_transition is inserted before each:
//   - indirectbr (computed goto): the target is a runtime address that
//     could be corrupted via memory tampering; bridge_lookup_bb_id resolves
//     it to a bb_id and bridge_transition verifies the bb_id is in succ_list
//     (the IR-level label list, since indirectbr's destinations are all
//     statically known).
//   - indirect call (function pointer): the callee is a runtime address;
//     bridge_lookup_bb_id resolves it, bridge_transition checks membership
//     in succ_list (= the set of all address-taken functions' entry bb_ids
//     in the module — coarse-grained, matches kCFI/Clang CFI convention).
//
// v1 scope: direct `br`, `switch`, `invoke`, `ret` are NOT covered by
// bridge_transition. br/switch targets are encoded in instruction bytes
// (caught by bridge_check); invoke/ret need separate mechanisms (exception
// handling tables, shadow stack) — see §7 future work.

#include "llvm/Pass.h"
#include "llvm/PassSupport.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Type.h"
#include "llvm/Support/raw_ostream.h"

using namespace llvm;

namespace {

static bool should_skip(const Function &F) {
    if (F.isDeclaration()) return true;
    StringRef N = F.getName();
    if (N == "bridge_check" || N == "bridge_init" || N == "bridge_abort" ||
        N == "bridge_transition" || N == "bridge_lookup_bb_id" ||
        N == "bridge_call_begin" || N == "bridge_call_end" ||
        N == "__bridge_get_text_base") {
        return true;
    }
    if (N.startswith("llvm.") || N.startswith("__llvm_")) return true;
    return false;
}

// Helper: is this CallInst calling a bridge_* function? We don't want to
// instrument calls to our own runtime functions (which would recurse).
static bool is_bridge_call(CallInst *CI) {
    Function *Callee = CI->getCalledFunction();
    if (!Callee) return false;
    StringRef N = Callee->getName();
    return N == "bridge_check" || N == "bridge_init" || N == "bridge_abort" ||
           N == "bridge_transition" || N == "bridge_lookup_bb_id" ||
           N == "bridge_call_begin" || N == "bridge_call_end";
}

struct BridgeInstrumentPass : public ModulePass {
    static char ID;
    BridgeInstrumentPass() : ModulePass(ID) {}

    bool runOnModule(Module &M) override {
        LLVMContext &Ctx = M.getContext();

        // Declare bridge_check and bridge_transition.
        FunctionCallee bridge_check_fn = M.getOrInsertFunction(
            "bridge_check",
            FunctionType::get(
                Type::getVoidTy(Ctx),
                {Type::getInt32Ty(Ctx)},
                false
            )
        );
        if (auto *F = dyn_cast<Function>(bridge_check_fn.getCallee())) {
            F->setLinkage(GlobalValue::ExternalLinkage);
        }
        FunctionCallee bridge_transition_fn = M.getOrInsertFunction(
            "bridge_transition",
            FunctionType::get(
                Type::getVoidTy(Ctx),
                {Type::getInt32Ty(Ctx), Type::getInt32Ty(Ctx)},
                false
            )
        );
        if (auto *F = dyn_cast<Function>(bridge_transition_fn.getCallee())) {
            F->setLinkage(GlobalValue::ExternalLinkage);
        }
        // bridge_lookup_bb_id(i8* addr) → i32 bb_id (or -1 if not a known BB)
        FunctionCallee bridge_lookup_fn = M.getOrInsertFunction(
            "bridge_lookup_bb_id",
            FunctionType::get(
                Type::getInt32Ty(Ctx),
                {Type::getInt8Ty(Ctx)->getPointerTo()},
                false
            )
        );
        if (auto *F = dyn_cast<Function>(bridge_lookup_fn.getCallee())) {
            F->setLinkage(GlobalValue::ExternalLinkage);
        }
        // bridge_call_begin(i32 call_site_id) and bridge_call_end(i32 call_site_id)
        // wrap each actual call instruction with shadow-stack push/pop.
        FunctionCallee bridge_call_begin_fn = M.getOrInsertFunction(
            "bridge_call_begin",
            FunctionType::get(
                Type::getVoidTy(Ctx),
                {Type::getInt32Ty(Ctx)},
                false
            )
        );
        if (auto *F = dyn_cast<Function>(bridge_call_begin_fn.getCallee())) {
            F->setLinkage(GlobalValue::ExternalLinkage);
        }
        FunctionCallee bridge_call_end_fn = M.getOrInsertFunction(
            "bridge_call_end",
            FunctionType::get(
                Type::getVoidTy(Ctx),
                {Type::getInt32Ty(Ctx)},
                false
            )
        );
        if (auto *F = dyn_cast<Function>(bridge_call_end_fn.getCallee())) {
            F->setLinkage(GlobalValue::ExternalLinkage);
        }

        // ----------------------------------------------------------------
        // Pass 1: assign bb_ids, insert bridge_check at every BB entry,
        //         record (bb_id, BB*) and BB*→bb_id map.
        // ----------------------------------------------------------------
        uint32_t next_bb_id = 0;
        DenseMap<const BasicBlock*, uint32_t> bb_id_map;
        DenseMap<const Function*, uint32_t> func_entry_bb_id;
        SmallVector<std::pair<uint32_t, BasicBlock*>, 64> bb_entries;
        uint32_t num_funcs = 0;

        for (Function &F : M) {
            if (should_skip(F)) continue;
            num_funcs++;
            for (BasicBlock &BB : F) {
                IRBuilder<> builder(&*BB.getFirstInsertionPt());
                builder.CreateCall(
                    bridge_check_fn,
                    {ConstantInt::get(Type::getInt32Ty(Ctx), next_bb_id)}
                );
                bb_id_map[&BB] = next_bb_id;
                bb_entries.push_back({next_bb_id, &BB});
                if (&BB == &F.getEntryBlock()) {
                    func_entry_bb_id[&F] = next_bb_id;
                }
                next_bb_id++;
            }
        }

        // ----------------------------------------------------------------
        // Collect address-taken functions. Each address-taken function's
        // entry BB id becomes part of the allowed set for every indirect
        // call site (coarse-grained, kCFI-style).
        // ----------------------------------------------------------------
        std::vector<uint32_t> addr_taken_entry_ids;
        for (Function &F : M) {
            if (should_skip(F)) continue;
            if (F.hasAddressTaken()) {
                auto it = func_entry_bb_id.find(&F);
                if (it != func_entry_bb_id.end()) {
                    addr_taken_entry_ids.push_back(it->second);
                }
            }
        }

        // ----------------------------------------------------------------
        // Compute succ_list per BB.
        //   - BB ending in `indirectbr` → succ_list = IR label list
        //   - BB containing an indirect call → succ_list += address-taken
        //     function entry bb_ids (union; over-approximates if BB has
        //     multiple CFI points — acceptable for v1, document in paper)
        //   - Other BBs → succ_list = empty
        // ----------------------------------------------------------------
        std::vector<std::vector<uint32_t>> succ_lists(bb_entries.size());
        for (auto &kv : bb_entries) {
            uint32_t cur_id = kv.first;
            BasicBlock *BB = kv.second;
            std::vector<uint32_t> succ_ids;

            // (a) indirectbr terminator: IR label list is the allowed set.
            if (auto *IBR = dyn_cast<IndirectBrInst>(BB->getTerminator())) {
                for (unsigned i = 0; i < IBR->getNumDestinations(); i++) {
                    BasicBlock *Succ = IBR->getDestination(i);
                    auto it = bb_id_map.find(Succ);
                    if (it != bb_id_map.end()) {
                        succ_ids.push_back(it->second);
                    }
                }
            }

            // (b) Indirect call anywhere in the BB: add address-taken
            //     function entry bb_ids to the allowed set.
            bool has_indirect_call = false;
            for (Instruction &I : *BB) {
                if (auto *CI = dyn_cast<CallInst>(&I)) {
                    if (!CI->getCalledFunction()) {
                        has_indirect_call = true;
                        break;
                    }
                }
            }
            if (has_indirect_call) {
                for (uint32_t entry_id : addr_taken_entry_ids) {
                    succ_ids.push_back(entry_id);
                }
            }

            // Dedup while preserving order.
            std::vector<uint32_t> dedup;
            for (uint32_t s : succ_ids) {
                if (std::find(dedup.begin(), dedup.end(), s) == dedup.end())
                    dedup.push_back(s);
            }
            succ_lists[cur_id] = std::move(dedup);
        }

        // ----------------------------------------------------------------
        // Pass 2: insert bridge_transition calls before each indirect branch
        // and indirect call. Collect CFI points first to avoid mutating
        // the BB iterator mid-traversal.
        // ----------------------------------------------------------------
        SmallVector<Instruction*, 32> cfi_points;
        uint32_t num_indirectbr = 0, num_indirect_call = 0;
        for (auto &kv : bb_entries) {
            BasicBlock *BB = kv.second;
            for (Instruction &I : *BB) {
                if (auto *IBR = dyn_cast<IndirectBrInst>(&I)) {
                    cfi_points.push_back(IBR);
                    num_indirectbr++;
                } else if (auto *CI = dyn_cast<CallInst>(&I)) {
                    if (!CI->getCalledFunction()) {
                        cfi_points.push_back(CI);
                        num_indirect_call++;
                    }
                }
            }
        }

        // Look up the cur_bb_id for each CFI point's containing BB.
        for (Instruction *I : cfi_points) {
            BasicBlock *BB = I->getParent();
            uint32_t cur_id = bb_id_map[BB];
            IRBuilder<> builder(I);
            Value *cur_id_v = ConstantInt::get(Type::getInt32Ty(Ctx), cur_id);

            Value *callee_addr = nullptr;
            if (auto *IBR = dyn_cast<IndirectBrInst>(I)) {
                // indirectbr's address is already i8*
                callee_addr = IBR->getAddress();
            } else if (auto *CI = dyn_cast<CallInst>(I)) {
                // Indirect call: callee operand is a function pointer Value
                // (FunctionType-based). Bitcast to i8* for bridge_lookup_bb_id.
                Value *callee = CI->getCalledOperand();
                callee_addr = builder.CreateBitCast(
                    callee, Type::getInt8Ty(Ctx)->getPointerTo()
                );
            }
            if (!callee_addr) continue;

            Value *target_id = builder.CreateCall(bridge_lookup_fn, {callee_addr});
            builder.CreateCall(bridge_transition_fn, {cur_id_v, target_id});
        }

        // ----------------------------------------------------------------
        // Pass 3: insert bridge_call_begin/end around each actual call (direct
        // or indirect) and assign call_site_ids. Each call site gets a unique
        // call_site_id; the Broker disassembles each containing BB to find the
        // call_index-th "bl bridge_call_end" and compute return_offset.
        //
        // For each CallInst (excluding calls to bridge_* runtime functions):
        //   call void @bridge_call_begin(i32 call_site_id)  ; BEFORE actual call
        //   ... actual call ...
        //   call void @bridge_call_end(i32 call_site_id)    ; AFTER actual call
        // ----------------------------------------------------------------
        struct CallSiteRec {
            uint32_t call_site_id;
            uint32_t containing_bb_id;
            uint32_t call_index_in_bb;
            CallInst *call_inst;
        };
        SmallVector<CallSiteRec, 32> call_sites;
        uint32_t next_call_site_id = 0;
        for (auto &kv : bb_entries) {
            uint32_t cur_bb_id = kv.first;
            BasicBlock *BB = kv.second;
            uint32_t call_index_in_bb = 0;
            for (Instruction &I : *BB) {
                auto *CI = dyn_cast<CallInst>(&I);
                if (!CI) continue;
                if (is_bridge_call(CI)) continue;
                call_sites.push_back({
                    next_call_site_id, cur_bb_id, call_index_in_bb, CI
                });
                next_call_site_id++;
                call_index_in_bb++;
            }
        }

        // Insert bridge_call_begin BEFORE each call and bridge_call_end AFTER.
        for (auto &rec : call_sites) {
            CallInst *CI = rec.call_inst;
            Value *cs_id_v = ConstantInt::get(
                Type::getInt32Ty(Ctx), rec.call_site_id
            );
            // bridge_call_begin BEFORE the actual call.
            IRBuilder<> before_builder(CI);
            before_builder.CreateCall(bridge_call_begin_fn, {cs_id_v});
            // bridge_call_end AFTER the actual call. Find the next instruction
            // (could be the terminator or another instruction) and insert before it.
            BasicBlock *BB = CI->getParent();
            BasicBlock::iterator it(CI);
            ++it;
            Instruction *next = (it == BB->end()) ? BB->getTerminator() : &*it;
            IRBuilder<> after_builder(next);
            after_builder.CreateCall(bridge_call_end_fn, {cs_id_v});
        }

        // ----------------------------------------------------------------
        // Emit .bridge_table (existing): bb_id → BB address.
        // ----------------------------------------------------------------
        Type *entry_ty = StructType::get(
            Type::getInt32Ty(Ctx),
            PointerType::get(Type::getInt8Ty(Ctx), 0)
        );
        Type *table_ty = ArrayType::get(entry_ty, bb_entries.size());

        std::vector<Constant*> entries;
        for (auto &kv : bb_entries) {
            uint32_t bb_id = kv.first;
            BasicBlock *BB = kv.second;
            Function *F = BB->getParent();
            Constant *bb_addr;
            if (BB == &F->getEntryBlock()) {
                bb_addr = ConstantExpr::getBitCast(
                    F, PointerType::get(Type::getInt8Ty(Ctx), 0)
                );
            } else {
                bb_addr = BlockAddress::get(F, BB);
            }
            Constant *entry = ConstantStruct::get(
                cast<StructType>(entry_ty),
                {
                    ConstantInt::get(Type::getInt32Ty(Ctx), bb_id),
                    bb_addr,
                }
            );
            entries.push_back(entry);
        }

        Constant *init = ConstantArray::get(
            cast<ArrayType>(table_ty), entries
        );
        auto *GV = new GlobalVariable(
            M, table_ty,
            /* isConstant */ true,
            GlobalValue::InternalLinkage,
            init,
            "__bridge_bb_table"
        );
        GV->setSection(".bridge_table");
        GV->setAlignment(Align(4));

        // ----------------------------------------------------------------
        // Emit .bridge_succ (new): flat i32 array with the layout:
        //   [num_entries, succ_total_size,
        //    for each BB: bb_id, succ_count, succ_ids...]
        // succ_list is non-empty only for BBs with indirect branches/calls.
        // ----------------------------------------------------------------
        uint32_t succ_total_count = 0;
        for (auto &sl : succ_lists) succ_total_count += sl.size();
        uint32_t succ_total_size = succ_total_count * 4;

        std::vector<Constant*> succ_flat;
        succ_flat.push_back(ConstantInt::get(
            Type::getInt32Ty(Ctx), bb_entries.size()
        ));
        succ_flat.push_back(ConstantInt::get(
            Type::getInt32Ty(Ctx), succ_total_size
        ));
        for (auto &kv : bb_entries) {
            uint32_t bb_id = kv.first;
            const auto &sl = succ_lists[bb_id];
            succ_flat.push_back(ConstantInt::get(
                Type::getInt32Ty(Ctx), bb_id
            ));
            succ_flat.push_back(ConstantInt::get(
                Type::getInt32Ty(Ctx), sl.size()
            ));
            for (uint32_t s : sl) {
                succ_flat.push_back(ConstantInt::get(
                    Type::getInt32Ty(Ctx), s
                ));
            }
        }

        Type *succ_elem_ty = Type::getInt32Ty(Ctx);
        Type *succ_table_ty = ArrayType::get(succ_elem_ty, succ_flat.size());
        Constant *succ_init = ConstantArray::get(
            cast<ArrayType>(succ_table_ty), succ_flat
        );
        auto *succ_GV = new GlobalVariable(
            M, succ_table_ty,
            /* isConstant */ true,
            GlobalValue::InternalLinkage,
            succ_init,
            "__bridge_bb_succ"
        );
        succ_GV->setSection(".bridge_succ");
        succ_GV->setAlignment(Align(4));

        // ----------------------------------------------------------------
        // Emit .bridge_callsite (new): flat i32 array with the layout:
        //   [num_callsites,
        //    for each call site: call_site_id, containing_bb_id, call_index_in_bb]
        // The Broker disassembles each containing BB to find the
        // call_index-th "bl bridge_call_end" instruction (skipping bl
        // bridge_call_begin and the actual call's bl), then computes
        // return_offset = bl_offset + size_of_bl_instruction.
        // ----------------------------------------------------------------
        std::vector<Constant*> cs_flat;
        cs_flat.push_back(ConstantInt::get(
            Type::getInt32Ty(Ctx), call_sites.size()
        ));
        for (auto &rec : call_sites) {
            cs_flat.push_back(ConstantInt::get(
                Type::getInt32Ty(Ctx), rec.call_site_id
            ));
            cs_flat.push_back(ConstantInt::get(
                Type::getInt32Ty(Ctx), rec.containing_bb_id
            ));
            cs_flat.push_back(ConstantInt::get(
                Type::getInt32Ty(Ctx), rec.call_index_in_bb
            ));
        }

        Type *cs_elem_ty = Type::getInt32Ty(Ctx);
        Type *cs_table_ty = ArrayType::get(cs_elem_ty, cs_flat.size());
        Constant *cs_init = ConstantArray::get(
            cast<ArrayType>(cs_table_ty), cs_flat
        );
        auto *cs_GV = new GlobalVariable(
            M, cs_table_ty,
            /* isConstant */ true,
            GlobalValue::InternalLinkage,
            cs_init,
            "__bridge_callsite"
        );
        cs_GV->setSection(".bridge_callsite");
        cs_GV->setAlignment(Align(4));

        errs() << "[bridge_pass] instrumented " << num_funcs << " functions, "
               << bb_entries.size() << " basic blocks; "
               << "bridge_transition at " << num_indirectbr << " indirectbr + "
               << num_indirect_call << " indirect call sites "
               << "(" << addr_taken_entry_ids.size() << " address-taken funcs); "
               << "bridge_call_begin/end at " << call_sites.size()
               << " call sites (backward CFI)\n";
        errs() << "[bridge_pass] emitted __bridge_bb_table (section .bridge_table, "
               << bb_entries.size() << " entries), __bridge_bb_succ "
               << "(section .bridge_succ, " << succ_flat.size()
               << " i32 words, " << succ_total_count << " total edges), and "
               << "__bridge_callsite (section .bridge_callsite, "
               << cs_flat.size() << " i32 words, " << call_sites.size()
               << " call sites)\n";
        return true;
    }
};

} // namespace

char BridgeInstrumentPass::ID = 0;
static RegisterPass<BridgeInstrumentPass>
    X("bridge-instrument", "Bridge BB instrumentation pass",
      false /* doesn't modify CFG */,
      false /* not analysis pass */);
