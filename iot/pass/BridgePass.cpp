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
        /* __bb_verify is LR-based (no arg) -- the runtime derives the block's
         * offset from its own LR. This avoids the backend eliding/reordering
         * a "mov r0,#id" arg-load at join/loop-header blocks. __cfi_call and
         * __bb_verify_ret keep their cont arg (they sit mid-block / at a
         * single-predecessor return target, so their arg-load is not elided). */
        FunctionCallee bbv  = M.getOrInsertFunction("__bb_verify",
                                  FunctionType::get(Void, {}, false));
        FunctionCallee bbvr = M.getOrInsertFunction("__bb_verify_ret",
                                  FunctionType::get(Void, {I32}, false));
        FunctionCallee cfic = M.getOrInsertFunction("__cfi_call",
                                  FunctionType::get(Void, {I32}, false));

        uint32_t nextId = 0;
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
                                cn.starts_with("sh_") || cn == "bridge_init")
                                continue;
                        }
                        calls.push_back(CB);
                    }

                /* (2) block-entry integrity verify (LR-based: no arg/id) */
                IRBuilder<> entry(&*B.getFirstInsertionPt());
                entry.CreateCall(bbv, {});
                changed = true;

                /* (3) around each real call: CFI push before, verify-ret after */
                for (CallBase *CB : calls) {
                    uint32_t cont = nextId++;
                    IRBuilder<> before(CB);
                    before.CreateCall(cfic, {ConstantInt::get(I32, cont)});
                    Instruction *afterPt = CB->getNextNode();
                    IRBuilder<> after(afterPt);
                    after.CreateCall(bbvr, {ConstantInt::get(I32, cont)});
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
