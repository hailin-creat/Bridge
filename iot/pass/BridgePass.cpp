#include "llvm/Passes/PassPlugin.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/ADT/SmallVector.h"
using namespace llvm;

namespace {
static bool shouldSkip(Function &F) {
    if (F.isDeclaration()) return true;
    StringRef n = F.getName();
    if (n.starts_with("__bb_verify") || n.starts_with("__cfi_") ||
        n == "cfi_fault" || n.starts_with("speck_") || n.starts_with("sh_") ||
        n == "bridge_init")
        return true;
    if (F.getSection().starts_with(".cfi")) return true;
    return false;
}

struct BridgePass : PassInfoMixin<BridgePass> {
    PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
        LLVMContext &ctx = M.getContext();
        Type *I32  = Type::getInt32Ty(ctx);
        Type *Void = Type::getVoidTy(ctx);
        /* __bb_verify is LR-based (no arg) — derives off from its own LR and
         * hash-looks-up the ledger. No cont arg, no shadow stack, no id2off —
         * the last_mov/bbvr_cont_off fragility is eliminated. The verify after
         * each call (at the return target) is ALSO __bb_verify — same function. */
        FunctionCallee bbv  = M.getOrInsertFunction("__bb_verify",
                                  FunctionType::get(Void, {}, false));

        bool changed = false;
        for (Function &F : M) {
            if (shouldSkip(F)) continue;
            for (BasicBlock &B : F) {
                /* (1) snapshot real, non-runtime, returning calls BEFORE any
                 *     insertion, so we never instrument our own hooks. */
                SmallVector<CallBase*, 8> calls;
                for (Instruction &I : B)
                    if (auto *CB = dyn_cast<CallBase>(&I)) {
                        if (isa<IntrinsicInst>(&I)) continue;
                        if (CB->doesNotReturn()) continue;
                        if (Function *callee = CB->getCalledFunction()) {
                            StringRef cn = callee->getName();
                            if (cn.starts_with("__bb_verify") ||
                                cn.starts_with("__cfi_") ||
                                cn == "cfi_fault" || cn.starts_with("speck_") ||
                                cn.starts_with("sh_") || cn == "bridge_init" ||
                                cn.starts_with("hsiphash"))
                                continue;
                        }
                        calls.push_back(CB);
                    }

                /* (2) block-entry integrity verify (LR-based: no arg) */
                IRBuilder<> entry(&*B.getFirstInsertionPt());
                entry.CreateCall(bbv, {});
                changed = true;

                /* (3) after each real call: __bb_verify at the return target
                 *     (LR-based — no cont, no shadow stack, no id2off). */
                for (CallBase *CB : calls) {
                    Instruction *afterPt = CB->getNextNode();
                    IRBuilder<> after(afterPt);
                    after.CreateCall(bbv, {});
                    changed = true;
                }
            }
        }
        return changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
    }
    static bool isRequired() { return true; }
};
} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo
llvmGetPassPluginInfo() {
    return {LLVM_PLUGIN_API_VERSION, "BridgePass", LLVM_VERSION_STRING,
            [](PassBuilder &PB) {
                PB.registerOptimizerLastEPCallback(
                    [](ModulePassManager &MPM, OptimizationLevel) {
                        MPM.addPass(BridgePass());
                    });
            }};
}
