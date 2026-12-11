using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace UnConfuserEx.Protections.AntiDebug
{
    internal class AntiDebugRemover : IProtection
    {
        public string Name => "AntiDebug";

        private enum AntiDebugType
        {
            Safe,
            Win32,
            Antinet
        };

        MethodDef? antiDebugMethod;
        AntiDebugType? antiDebugType;
        private readonly List<MethodDef> watchdogMethods = new();

        public bool IsPresent(ref ModuleDefMD module)
        {
            watchdogMethods.Clear();
            var cctor = module.GlobalType.FindStaticConstructor();

            if (cctor != null && cctor.HasBody && cctor.Body.Instructions.Count > 0)
            {
                IList<Instruction> instrs;

                // Check the first call in the cctor
                if (cctor.Body.Instructions[0].OpCode == OpCodes.Call)
                {
                    var method = cctor.Body.Instructions[0].Operand as MethodDef;

                    if (method != null && method.HasBody)
                    {
                        instrs = method.Body.Instructions;

                        for (int i = 0; i < instrs.Count; i++)
                        {

                            // Check for safe AntiDebug
                            if (instrs[i].OpCode == OpCodes.Ldstr &&
                                instrs[i].Operand is String str1 &&
                                str1 == "COR_ENABLE_PROFILING")
                            {
                                antiDebugMethod = method;
                                antiDebugType = AntiDebugType.Safe;
                                return true;
                            }
                            // Check for win32 AntiDebug
                            else if (instrs[i].OpCode == OpCodes.Ldstr &&
                                instrs[i].Operand is String str2 &&
                                str2 == "_ENABLE_PROFILING")
                            {
                                antiDebugMethod = method;
                                antiDebugType = AntiDebugType.Win32;
                                return true;
                            }
                            // Check for antinet AntiDebug
                            else if (instrs[i].OpCode == OpCodes.Ldnull &&
                                i + 1 < instrs.Count &&
                                instrs[i + 1].OpCode == OpCodes.Call &&
                                instrs[i + 1].Operand is MemberRef m &&
                                m.Name == "FailFast")
                            {
                                antiDebugMethod = method;
                                antiDebugType = AntiDebugType.Antinet;
                                return true;
                            }
                        }
                    }

                }
            }

            // Thread-watchdog variant: a <Module> method that loops on
            // Debugger.IsAttached/IsLogging + Thread.Sleep and calls
            // Environment.FailFast(null). It is not necessarily the first
            // call in the cctor, so scan every global method.
            foreach (var method in module.GlobalType.Methods)
            {
                if (!method.HasBody)
                    continue;
                if (IsWatchdog(method))
                    watchdogMethods.Add(method);
            }

            return watchdogMethods.Any();
        }

        private static bool IsWatchdog(MethodDef method)
        {
            var instrs = method.Body.Instructions;
            var hasFailFast = false;
            var hasDebuggerCheck = false;
            for (var i = 0; i < instrs.Count; i++)
            {
                if (instrs[i].Operand is IMethod called)
                {
                    var decl = called.DeclaringType != null ? called.DeclaringType.FullName.ToString() : "";
                    if (decl == "System.Environment" && called.Name.ToString() == "FailFast")
                    {
                        // FailFast() / FailFast(null) antipattern is an ldnull first
                        if (i == 0 || instrs[i - 1].OpCode.Code == Code.Ldnull)
                            hasFailFast = true;
                    }
                    if (decl == "System.Diagnostics.Debugger" &&
                        (called.Name.ToString() == "get_IsAttached" || called.Name.ToString() == "IsLogging"))
                        hasDebuggerCheck = true;
                }
            }
            return hasFailFast && hasDebuggerCheck;
        }

        public bool Remove(ref ModuleDefMD module)
        {
            var acted = false;

            if (antiDebugType.HasValue)
            {
                var cctor = module.GlobalType.FindStaticConstructor()!;

                // All of the AntiDebug can be removed this easily for the
                // classic first-call-in-cctor layout.
                switch (antiDebugType)
                {
                    case AntiDebugType.Safe:
                    case AntiDebugType.Win32:
                    case AntiDebugType.Antinet:
                        if (cctor.Body.Instructions.Count > 0)
                        {
                            cctor.Body.Instructions.RemoveAt(0);
                            acted = true;
                        }
                        break;
                }
            }

            foreach (var watchdog in watchdogMethods.ToList())
            {
                // Remove external call sites: `ldnull; call watchdog`
                // statements (the usual <Module>.cctor startup). Skip this
                // watchdog entirely if some other method takes its address
                // (ldftn) outside its own body.
                var blocked = false;
                foreach (var type in module.GetTypes())
                {
                    foreach (var method in type.Methods)
                    {
                        if (!method.HasBody || method == watchdog)
                            continue;
                        if (method.Body.Instructions.Any(i =>
                            (i.OpCode.Code == Code.Ldftn || i.OpCode.Code == Code.Ldvirtftn) &&
                            i.Operand is IMethod mm && mm.ResolveMethodDef() == watchdog))
                            blocked = true;
                    }
                }
                if (blocked)
                    continue;

                foreach (var type in module.GetTypes())
                {
                    foreach (var method in type.Methods)
                    {
                        if (!method.HasBody || method == watchdog)
                            continue;
                        var instrs = method.Body.Instructions;
                        for (var i = instrs.Count - 1; i >= 0; i--)
                        {
                            if (instrs[i].OpCode.Code != Code.Call)
                                continue;
                            if (instrs[i].Operand is not IMethod called || called.ResolveMethodDef() != watchdog)
                                continue;
                            // void(object) startup call: drop the call and its single ldnull arg push
                            instrs.RemoveAt(i);
                            if (i > 0 && instrs[i - 1].OpCode.Code == Code.Ldnull)
                                instrs.RemoveAt(i - 1);
                            acted = true;
                        }
                    }
                }

                module.GlobalType.Methods.Remove(watchdog);
                acted = true;
            }

            return acted;
        }
    }
}
