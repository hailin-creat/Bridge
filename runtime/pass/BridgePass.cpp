#include "llvm/Passes/PassPlugin.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/ADT/SmallVector.h"
using namespace llvm;

namespace {
static bool shouldSkip(Function &F) {
    if (F.isDeclaration()) return true;
    StringRef n = F.getName();
    if (n.starts_with("__bb_verify") || n.starts_with("__cfi_") ||
        n.starts_with("__shadow_") ||
        n == "cfi_fault" || n.starts_with("speck_") || n.starts_with("sh_") ||
        n == "bridge_init")
        return true;
    if (F.getSection().starts_with(".cfi")) return true;
    return false;
}

/* name of the naked musttail restore stub for a return type, or nullptr if the
 * return type isn't supported (those functions get forward-only CFI). The stub
 * takes no args (() is always a prefix of the caller's arg list -> any caller
 * matches); only the return type must match (musttail requirement). */
static const char *restore_name(Type *retty, LLVMContext &ctx) {
    if (retty->isVoidTy()) return "__shadow_restore_void";
    if (retty == Type::getInt32Ty(ctx)) return "__shadow_restore_i32";
    return nullptr;
}

/* musttail requires the caller be tail-callable: no varargs, no dynamic stack
 * allocation, no byval/sret/preallocated/swifterror/nest args. Functions that
 * fail this (e.g. printf-style variadic ports) get forward __bb_verify only --
 * no musttail (so no crash/hang) and no backward shadow. */
static bool isTailCallable(Function &F) {
    if (F.isVarArg()) return false;
    for (const Argument &A : F.args())
        if (A.hasByValAttr() || A.hasStructRetAttr() ||
            A.hasPreallocatedAttr() || A.hasSwiftErrorAttr() || A.hasNestAttr())
            return false;
    for (const BasicBlock &B : F)
        for (const Instruction &I : B)
            if (const auto *AI = dyn_cast<AllocaInst>(&I))
                if (!AI->isStaticAlloca())
                    return false;
    return true;
}

struct BridgePass : PassInfoMixin<BridgePass> {
    PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
        LLVMContext &ctx = M.getContext();
        Type *I32  = Type::getInt32Ty(ctx);
        Type *Void = Type::getVoidTy(ctx);
        FunctionCallee bbv   = M.getOrInsertFunction("__bb_verify",
                                    FunctionType::get(Void, {}, false));
        FunctionCallee spush = M.getOrInsertFunction("__shadow_push",
                                    FunctionType::get(Void, {I32}, false));
        Function *ra_intr = Intrinsic::getDeclaration(&M, Intrinsic::returnaddress);
        Constant *zero = ConstantInt::get(I32, 0);

        bool changed = false;
        for (Function &F : M) {
            if (shouldSkip(F)) continue;
            Type *retty = F.getReturnType();
            const char *rname = restore_name(retty, ctx);

            /* collect all return points (terminators) -- needed to decide
             * backward CFI (a function with no ret is noreturn -> no shadow). */
            SmallVector<ReturnInst*, 8> rets;
            for (BasicBlock &B : F)
                if (auto *RI = dyn_cast<ReturnInst>(B.getTerminator()))
                    rets.push_back(RI);

            /* backward (keyed shadow) only for: supported return type +
             * tail-callable + has a ret. Otherwise forward-only. */
            bool do_shadow = rname && isTailCallable(F) && !rets.empty();

            if (do_shadow) {
                /* function-entry shadow push: real return address via
                 * @llvm.returnaddress(0). CSE is harmless -- only read at entry
                 * to save it; the ret side returns via the shadow, never re-reads. */
                IRBuilder<> b(&*F.getEntryBlock().getFirstInsertionPt());
                Value *ra = b.CreatePtrToInt(b.CreateCall(ra_intr, {zero}), I32);
                b.CreateCall(spush, {ra});
                changed = true;
            }

            for (BasicBlock &B : F) {
                /* (1) snapshot real calls BEFORE any insertion (rets already
                 *     collected above). */
                SmallVector<CallBase*, 8> calls;
                for (Instruction &I : B)
                    if (auto *CB = dyn_cast<CallBase>(&I)) {
                        if (isa<IntrinsicInst>(&I)) continue;
                        if (CB->doesNotReturn()) continue;
                        if (Function *callee = CB->getCalledFunction()) {
                            StringRef cn = callee->getName();
                            if (cn.starts_with("__bb_verify") || cn.starts_with("__cfi_") ||
                                cn.starts_with("__shadow_") || cn == "cfi_fault" ||
                                cn.starts_with("speck_") || cn.starts_with("sh_") ||
                                cn == "bridge_init" || cn.starts_with("hsiphash"))
                                continue;
                        }
                        calls.push_back(CB);
                    }

                /* (2) block-entry integrity verify (forward, ledger, LR-based).
                 *     Done for ALL functions (incl. forward-only ones). */
                {
                    IRBuilder<> b(&*B.getFirstInsertionPt());
                    b.CreateCall(bbv, {});
                    changed = true;
                }

                /* (3) after each real call: __bb_verify at the return target (forward). */
                for (CallBase *CB : calls) {
                    IRBuilder<> b(CB->getNextNode());
                    b.CreateCall(bbv, {});
                    changed = true;
                }
            }

            /* (4) before each ret: musttail __shadow_restore_<retty>(<retval>); ret <result>.
             * Only for backward-CFI functions. musttail forces the backend to emit
             * the epilogue (restore callee-saved + dealloc SP) then a tail-jump
             * (b, not bl) to the naked stub, which verifies the shadow MAC and bx's
             * to the shadow-saved address -- bypassing any corrupted saved-LR.
             * The return value is passed AS THE ARG (in r0): it keeps the retval
             * computation live (not DCE'd) and the stub preserves r0, so the return
             * value reaches the caller (arg == return value, both r0). */
            if (do_shadow) {
                FunctionCallee restore = retty->isVoidTy()
                    ? M.getOrInsertFunction(rname, FunctionType::get(Void, {}, false))
                    : M.getOrInsertFunction(rname, FunctionType::get(retty, {retty}, false));
                for (ReturnInst *RI : rets) {
                    IRBuilder<> b(RI);
                    CallInst *ci = retty->isVoidTy()
                        ? b.CreateCall(restore, {})
                        : b.CreateCall(restore, {RI->getReturnValue()});
                    ci->setTailCallKind(CallInst::TCK_MustTail);
                    if (!retty->isVoidTy())
                        RI->setOperand(0, ci);   /* ret <musttail result> == ret <retval> */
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
