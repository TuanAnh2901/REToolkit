using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using dnlib.DotNet.Writer;

namespace ProxyFixCli;

internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length < 1 || args.Contains("-h") || args.Contains("--help"))
        {
            Console.WriteLine("Usage: ProxyFixCli <input.dll|input.exe> [output] [--remove-junk] [--no-inline] [--inline-max-instructions <n>]");
            Console.WriteLine("  output defaults to <name>_noproxy<ext> next to input (same as GUI v2).");
            Console.WriteLine("  --remove-junk  delete proxy/inlined static methods (and empty static classes) left unreferenced.");
            Console.WriteLine("  (default)      also inline small static methods at their call sites (disable with --no-inline).");
            return 2;
        }

        var input = args[0];
        var removeJunk = args.Contains("--remove-junk");
        var inlineStatics = !args.Contains("--no-inline");
        var maxInstr = 200;
        var maxIdx = Array.IndexOf(args, "--inline-max-instructions");
        if (maxIdx >= 0 && maxIdx + 1 < args.Length && int.TryParse(args[maxIdx + 1], out var parsed))
            maxInstr = parsed;
        var output = args.Skip(1).FirstOrDefault(a => !a.StartsWith("-") && a != maxInstr.ToString());
        // avoid treating the value of --inline-max-instructions as output path
        if (maxIdx >= 0)
        {
            var out2 = args.Skip(1).Where((a, i) => i + 1 != maxIdx).FirstOrDefault(a => !a.StartsWith("-"));
            output = out2;
        }
        output ??= Path.Combine(Path.GetDirectoryName(input)!,
            $"{Path.GetFileNameWithoutExtension(input)}_noproxy{Path.GetExtension(input)}");

        if (!File.Exists(input))
        {
            Console.Error.WriteLine($"file not found: {input}");
            return 1;
        }

        ModuleDefMD module;
        try { module = ModuleDefMD.Load(input); }
        catch (BadImageFormatException) { Console.Error.WriteLine("not a .NET PE file."); return 1; }

        var (fixedCalls, removedJunk, inlined, deadRemoved, removedTypes) = ProxyFixer.Fix(module, removeJunk, inlineStatics, maxInstr);
        try { module.Write(output); }
        catch (ModuleWriterException)
        {
            var opts = new ModuleWriterOptions { Logger = DummyLogger.NoThrowInstance };
            module.Write(output, opts);
        }

        Console.WriteLine($"fixed={fixedCalls} removed-junk={removedJunk} inlined={inlined} dead-removed={deadRemoved} removed-types={removedTypes} output={output}");
        return 0;
    }
}

internal static class ProxyFixer
{
    public static (int fixedCalls, int removedJunk, int inlined, int deadRemoved, int removedTypes) Fix(
        ModuleDefMD module, bool removeJunk, bool inlineStatics, int maxInstr)
    {
        var junk = new HashSet<MethodDef>();
        var fixedCalls = FixProxies(module, junk);

        var inlinedCount = 0;
        var inlinedMethods = new HashSet<MethodDef>();
        var modifiedCallers = new HashSet<MethodDef>();
        if (inlineStatics)
            inlinedCount = InlineStaticMethods(module, maxInstr, inlinedMethods, modifiedCallers);

        foreach (var caller in modifiedCallers)
        {
            try
            {
                if (caller.HasBody && caller.DeclaringType != null && caller.DeclaringType.Methods.Contains(caller))
                {
                    caller.Body.SimplifyBranches();
                    caller.Body.UpdateInstructionOffsets();
                }
            }
            catch { }
        }

        var removed = 0;
        var deadRemoved = 0;
        var removedTypes = 0;
        if (removeJunk)
        {
            var candidates = new HashSet<MethodDef>(junk);
            candidates.UnionWith(inlinedMethods);
            removed = RemoveDeadMethods(module, candidates, out deadRemoved, out removedTypes);
        }
        return (fixedCalls, removed, inlinedCount, deadRemoved, removedTypes);
    }

    // ---- Stage 1: classic ConfuserEx RefProxy forwarding stubs (param+2) ----
    // Body is exactly [ldarg.0 .. ldarg.(n-1), call/callvirt/newobj, ret];
    // replacing the call opcode/operand is stack-exact, like the original code.
    private static int FixProxies(ModuleDefMD module, HashSet<MethodDef> junk)
    {
        var fixedCalls = 0;
        foreach (var type in module.GetTypes())
        {
            foreach (var method in type.Methods)
            {
                if (!method.HasBody)
                    continue;
                foreach (var instr in method.Body.Instructions)
                {
                    if (instr.OpCode.Code != Code.Call)
                        continue;
                    try
                    {
                        if (instr.Operand is not IMethod called)
                            continue;
                        var target = called.ResolveMethodDef();
                        if (target == null || !target.IsStatic || !target.HasBody || target == method)
                            continue;
                        if (target.GenericParameters.Count > 0 || (target.DeclaringType != null && target.DeclaringType.GenericParameters.Count > 0))
                            continue;
                        var realOperand = GetProxyTarget(target, out var realOp);
                        if (realOperand == null)
                            continue;
                        instr.OpCode = realOp;
                        instr.Operand = realOperand;
                        fixedCalls++;
                        junk.Add(target);
                    }
                    catch { /* keep original instruction on any analysis failure */ }
                }
            }
        }
        return fixedCalls;
    }

    private static object? GetProxyTarget(MethodDef proxy, out OpCode realOp)
    {
        var body = proxy.Body.Instructions.ToArray();
        realOp = OpCodes.Nop;
        if (body.Length < 2)
            return null;
        var last = body.Length - 2;
        if (!body[last].OpCode.Equals(OpCodes.Newobj) && !body[last].OpCode.Equals(OpCodes.Call) && !body[last].OpCode.Equals(OpCodes.Callvirt))
            return null;
        if (body[last + 1].OpCode.Code != Code.Ret)
            return null;
        if (body.Length != proxy.Parameters.Count + 2)
            return null;
        realOp = body[last].OpCode;
        return body[last].Operand;
    }

    // ---- Stage 2: inline small static helper methods at call sites ----
    // Splices the callee body into the caller: arguments on the stack are
    // popped into fresh temp locals, ldarg becomes ldloc(temp), the callee
    // locals are cloned, ret becomes br-to-end. Handles multi-statement
    // helpers, branches and exception handlers, and generic methods via
    // generic-argument substitution at each call site.
    private static int InlineStaticMethods(ModuleDefMD module, int maxInstr,
        HashSet<MethodDef> inlinedMethods, HashSet<MethodDef> modifiedCallers)
    {
        var engine = new Inliner(module, maxInstr);
        var total = 0;
        for (var round = 0; round < 10; round++)
        {
            var sites = new List<(MethodDef caller, Instruction instr, IMethod called)>();
            foreach (var type in module.GetTypes())
            {
                foreach (var method in type.Methods)
                {
                    if (!method.HasBody)
                        continue;
                    foreach (var instr in method.Body.Instructions.ToList())
                    {
                        if (instr.OpCode.Code != Code.Call)
                            continue;
                        if (instr.Operand is not IMethod called)
                            continue;
                        var target = called.ResolveMethodDef();
                        if (target == null || target == method)
                            continue;
                        if (!engine.IsEligible(target))
                            continue;
                        sites.Add((method, instr, called));
                    }
                }
            }

            var roundCount = 0;
            foreach (var (caller, instr, called) in sites)
            {
                var target = called.ResolveMethodDef();
                if (target == null)
                    continue;
                if (engine.TryInline(caller, instr, target, called))
                {
                    roundCount++;
                    total++;
                    inlinedMethods.Add(target);
                    modifiedCallers.Add(caller);
                }
            }
            if (roundCount == 0)
                break;
        }
        return total;
    }

    private sealed class Inliner
    {
        private readonly ModuleDefMD module;
        private readonly int maxInstr;
        private readonly Dictionary<MethodDef, bool> eligibleCache = new();

        public Inliner(ModuleDefMD module, int maxInstr)
        {
            this.module = module;
            this.maxInstr = maxInstr;
        }

        public bool IsEligible(MethodDef m)
        {
            if (eligibleCache.TryGetValue(m, out var cached))
                return cached;
            var ok = IsEligibleCore(m);
            eligibleCache[m] = ok;
            return ok;
        }

        private bool IsEligibleCore(MethodDef m)
        {
            if (!m.IsStatic || !m.HasBody || m.MethodSig == null)
                return false;
            var name = m.Name.ToString();
            if (name == ".ctor" || name == ".cctor")
                return false;
            var decl = m.DeclaringType;
            if (decl == null || !decl.IsClass)
                return false;
            var inStaticClass = decl.Attributes.HasFlag(TypeAttributes.Abstract) && decl.Attributes.HasFlag(TypeAttributes.Sealed);
            if (!inStaticClass && !IsHarmonyPatchType(decl))
                return false; // static-class helpers, plus private helpers in Harmony patch classes
            if (m.MethodSig.ParamsAfterSentinel != null && m.MethodSig.ParamsAfterSentinel.Count > 0)
                return false;
            if (m.MethodSig.RetType != null && m.MethodSig.RetType.IsByRef)
                return false;
            if (m.MethodSig.Params.Any(p => p.IsByRef))
                return false;

            var body = m.Body;
            if (body.Instructions.Count == 0 || body.Instructions.Count > maxInstr)
                return false;
            if (m.Parameters.Count != m.MethodSig.Params.Count)
                return false;

            var instrs = body.Instructions;
            foreach (var instr in instrs)
            {
                switch (instr.OpCode.Code)
                {
                    case Code.Tailcall:
                    case Code.Jmp:
                    case Code.Localloc:
                    case Code.Arglist:
                    case Code.Refanyval:
                    case Code.Refanytype:
                    case Code.Mkrefany:
                        return false;
                }
                if (instr.Operand is IMethod called && called.ResolveMethodDef() == m)
                    return false; // (mutually) self-recursive at this level
            }

            if (body.ExceptionHandlers.Count > 0)
            {
                // ret must not sit inside a try/handler region: it becomes a
                // br to the end marker, and branching out of a region is illegal.
                var regions = new List<(int start, int end)>();
                foreach (var h in body.ExceptionHandlers)
                {
                    regions.Add((IndexOf(instrs, h.TryStart), IndexOf(instrs, h.TryEnd)));
                    regions.Add((IndexOf(instrs, h.HandlerStart), IndexOf(instrs, h.HandlerEnd)));
                    if (h.FilterStart != null)
                        regions.Add((IndexOf(instrs, h.FilterStart), IndexOf(instrs, h.HandlerStart)));
                }
                for (var i = 0; i < instrs.Count; i++)
                {
                    if (instrs[i].OpCode.Code != Code.Ret)
                        continue;
                    foreach (var (s, e) in regions)
                    {
                        if (s >= 0 && i >= s && i < e)
                            return false;
                    }
                }
            }
            return true;
        }

        private static int IndexOf(IList<Instruction> list, Instruction? instr)
        {
            if (instr == null)
                return list.Count;
            for (var i = 0; i < list.Count; i++)
                if (ReferenceEquals(list[i], instr))
                    return i;
            return list.Count;
        }

        public bool TryInline(MethodDef caller, Instruction callInstr, MethodDef target, IMethod called)
        {
            try
            {
                var callerBody = caller.Body;
                if (!callerBody.Instructions.Contains(callInstr))
                    return false;
                // Do not splice across one of the caller's own EH boundaries.
                foreach (var h in callerBody.ExceptionHandlers)
                {
                    if (h.TryStart == callInstr || h.TryEnd == callInstr ||
                        h.HandlerStart == callInstr || h.HandlerEnd == callInstr || h.FilterStart == callInstr)
                        return false;
                }

                // Generic arguments supplied by this concrete call site.
                IList<TypeSig>? typeArgs = null;
                IList<TypeSig>? methodArgs = null;
                if (called is MethodSpec spec)
                {
                    methodArgs = spec.GenericInstMethodSig?.GenericArguments;
                    if (spec.Method != null && spec.Method.DeclaringType is TypeSpec ts && ts.TypeSig is GenericInstSig gis)
                        typeArgs = gis.GenericArguments;
                    else if (target.DeclaringType != null && target.DeclaringType.GenericParameters.Count > 0)
                        return false;
                    if (target.GenericParameters.Count > 0 &&
                        (methodArgs == null || methodArgs.Count != target.GenericParameters.Count))
                        return false;
                }
                else if (target.GenericParameters.Count > 0 ||
                         (target.DeclaringType != null && target.DeclaringType.GenericParameters.Count > 0))
                {
                    return false;
                }
                var sub = new Substitutor(typeArgs, methodArgs);

                var targetBody = target.Body;
                var paramTypes = target.MethodSig.Params.Select(p => sub.SubBoth(p)).ToList();

                // Pre-validate operands so a failed inline leaves nothing mutated.
                var paramMap = new Dictionary<Parameter, Local>();
                foreach (var instr in targetBody.Instructions)
                {
                    if (instr.Operand is Parameter p && !target.Parameters.Contains(p))
                        return false;
                    if (instr.Operand is Local l && !targetBody.Variables.Contains(l))
                        return false;
                    if (instr.Operand is Instruction ti && !targetBody.Instructions.Contains(ti))
                        return false;
                    if (instr.Operand is Instruction[] arr && arr.Any(a => !targetBody.Instructions.Contains(a)))
                        return false;
                }

                var temps = new List<Local>();
                foreach (var t in paramTypes)
                {
                    var local = new Local(t);
                    callerBody.Variables.Add(local);
                    temps.Add(local);
                }
                for (var i = 0; i < target.Parameters.Count; i++)
                    paramMap[target.Parameters[i]] = temps[i];

                var localMap = new Dictionary<Local, Local>();
                foreach (var v in targetBody.Variables)
                {
                    var nl = new Local(sub.SubBoth(v.Type));
                    callerBody.Variables.Add(nl);
                    localMap[v] = nl;
                }

                var endNop = new Instruction(OpCodes.Nop);
                var map = new Dictionary<Instruction, Instruction>();
                foreach (var old in targetBody.Instructions)
                    map[old] = new Instruction();

                var cloned = new List<Instruction>();
                foreach (var old in targetBody.Instructions)
                {
                    var ni = map[old];
                    var code = old.OpCode.Code;
                    if (code == Code.Ret)
                    {
                        ni.OpCode = OpCodes.Br;
                        ni.Operand = endNop;
                    }
                    else if (code is Code.Ldarg_0 or Code.Ldarg_1 or Code.Ldarg_2 or Code.Ldarg_3)
                    {
                        // short forms carry the index in the opcode, operand is null
                        var idxA = (int)(code - Code.Ldarg_0);
                        ni.OpCode = OpCodes.Ldloc;
                        ni.Operand = temps[idxA];
                    }
                    else if (code is Code.Ldloc_0 or Code.Ldloc_1 or Code.Ldloc_2 or Code.Ldloc_3)
                    {
                        var idxL = (int)(code - Code.Ldloc_0);
                        ni.OpCode = OpCodes.Ldloc;
                        ni.Operand = localMap[targetBody.Variables[idxL]];
                    }
                    else if (code is Code.Stloc_0 or Code.Stloc_1 or Code.Stloc_2 or Code.Stloc_3)
                    {
                        var idxS = (int)(code - Code.Stloc_0);
                        ni.OpCode = OpCodes.Stloc;
                        ni.Operand = localMap[targetBody.Variables[idxS]];
                    }
                    else if (old.Operand is Parameter p)
                    {
                        var temp = paramMap[p];
                        switch (code)
                        {
                            case Code.Ldarga:
                            case Code.Ldarga_S:
                                ni.OpCode = OpCodes.Ldloca; break;
                            case Code.Starg:
                            case Code.Starg_S:
                                ni.OpCode = OpCodes.Stloc; break;
                            default:
                                ni.OpCode = OpCodes.Ldloc; break;
                        }
                        ni.Operand = temp;
                    }
                    else if (old.Operand is Local l)
                    {
                        var nl = localMap[l];
                        ni.OpCode = code switch
                        {
                            Code.Ldloca or Code.Ldloca_S => OpCodes.Ldloca,
                            Code.Stloc or Code.Stloc_S => OpCodes.Stloc,
                            _ => OpCodes.Ldloc,
                        };
                        ni.Operand = nl;
                    }
                    else
                    {
                        ni.OpCode = NormalizeBranch(old.OpCode);
                        ni.Operand = TransformOperand(old.Operand, sub, map);
                    }
                    cloned.Add(ni);
                }

                var seq = new List<Instruction>();
                for (var i = temps.Count - 1; i >= 0; i--)
                    seq.Add(Instruction.Create(OpCodes.Stloc, temps[i]));
                seq.AddRange(cloned);
                seq.Add(endNop);

                // Branches/EH in the caller that targeted the call now target the splice.
                foreach (var ins in callerBody.Instructions.ToList())
                {
                    if (ins.Operand == callInstr)
                        ins.Operand = seq[0];
                    else if (ins.Operand is Instruction[] arr)
                    {
                        for (var j = 0; j < arr.Length; j++)
                            if (arr[j] == callInstr)
                                arr[j] = seq[0];
                    }
                }

                var idx = callerBody.Instructions.IndexOf(callInstr);
                foreach (var s in seq)
                    callerBody.Instructions.Insert(idx++, s);
                callerBody.Instructions.Remove(callInstr);

                Instruction MapOrEnd(Instruction? i) => i == null ? endNop : map[i];
                foreach (var h in targetBody.ExceptionHandlers)
                {
                    var nh = new ExceptionHandler(h.HandlerType)
                    {
                        TryStart = MapOrEnd(h.TryStart),
                        TryEnd = MapOrEnd(h.TryEnd),
                        HandlerStart = MapOrEnd(h.HandlerStart),
                        HandlerEnd = MapOrEnd(h.HandlerEnd),
                        FilterStart = h.FilterStart == null ? null : map[h.FilterStart],
                        CatchType = TransformOperand(h.CatchType, sub, map) as ITypeDefOrRef,
                    };
                    callerBody.ExceptionHandlers.Add(nh);
                }

                if (targetBody.InitLocals)
                    callerBody.InitLocals = true;
                callerBody.MaxStack = (ushort)Math.Max((int)callerBody.MaxStack, (int)targetBody.MaxStack + temps.Count + 8);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static OpCode NormalizeBranch(OpCode op) => op.Code switch
        {
            Code.Br_S => OpCodes.Br,
            Code.Beq_S => OpCodes.Beq,
            Code.Bge_S => OpCodes.Bge,
            Code.Bgt_S => OpCodes.Bgt,
            Code.Ble_S => OpCodes.Ble,
            Code.Blt_S => OpCodes.Blt,
            Code.Bne_Un_S => OpCodes.Bne_Un,
            Code.Bge_Un_S => OpCodes.Bge_Un,
            Code.Bgt_Un_S => OpCodes.Bgt_Un,
            Code.Ble_Un_S => OpCodes.Ble_Un,
            Code.Blt_Un_S => OpCodes.Blt_Un,
            Code.Leave_S => OpCodes.Leave,
            _ => op,
        };

        private static object? TransformOperand(object? operand, Substitutor sub, Dictionary<Instruction, Instruction> map)
        {
            switch (operand)
            {
                case null:
                    return null;
                case Instruction ins:
                    return map[ins];
                case Instruction[] arr:
                    return arr.Select(a => map[a]).ToArray();
                case TypeSig ts:
                    return sub.SubBoth(ts);
                case MethodSig ms:
                    return sub.SubBoth(ms);
                case GenericInstMethodSig gims:
                    return sub.SubGenericInst(gims);
                case FieldSig fs:
                    return sub.SubFieldSig(fs);
                case IMethod m:
                    return sub.SubMethod(m);
                case IField f:
                    return sub.SubField(f);
                case ITypeDefOrRef t:
                    return sub.SubTypeRef(t);
                default:
                    return operand;
            }
        }
    }

    // ---- Dead code removal ----
    private static int RemoveDeadMethods(ModuleDefMD module, HashSet<MethodDef> candidates, out int deadRemoved, out int removedTypes)
    {
        removedTypes = 0;
        deadRemoved = 0;
        var referenced = new HashSet<MethodDef>();
        foreach (var type in module.GetTypes())
        {
            foreach (var method in type.Methods)
            {
                if (!method.HasBody || candidates.Contains(method))
                    continue;
                foreach (var instr in method.Body.Instructions)
                    CollectMethodRefs(instr.Operand, referenced);
            }
        }

        var removed = 0;
        foreach (var cand in candidates.ToList())
        {
            var name = cand.Name.ToString();
            if (name == ".ctor" || name == ".cctor")
                continue;
            if (referenced.Contains(cand))
                continue;
            if (cand.DeclaringType != null && cand.DeclaringType.Methods.Remove(cand))
                removed++;
        }

        // Dead static helpers: never referenced by any remaining code and
        // never inlined (unused template helpers). Remove iteratively so
        // helpers only called by other dead helpers also go. Protected:
        // methods/types carrying non-MethodImpl attributes (Harmony patches
        // etc.), byref-parameter methods, and names used as string literals
        // (possible reflection lookup).
        var stringLiterals = new HashSet<string>();
        foreach (var type0 in module.GetTypes())
            foreach (var method0 in type0.Methods)
                if (method0.HasBody)
                    foreach (var instr in method0.Body.Instructions)
                        if (instr.Operand is string s)
                            stringLiterals.Add(s);

        while (true)
        {
            var refs = new HashSet<MethodDef>();
            foreach (var type0 in module.GetTypes())
                foreach (var method0 in type0.Methods)
                    if (method0.HasBody)
                        foreach (var instr in method0.Body.Instructions)
                            CollectMethodRefs(instr.Operand, refs);

            var dead = new List<MethodDef>();
            foreach (var type0 in module.GetTypes())
            {
                if (!IsStaticClass(type0) && type0 != module.GlobalType && !IsHarmonyPatchType(type0))
                    continue;
                if (type0.CustomAttributes.Any(a => a.AttributeType.Name.ToString() is var an && an != "MethodImplAttribute" && an != "HarmonyPatchAttribute"))
                    continue;
                foreach (var m in type0.Methods)
                {
                    if (!m.IsStatic || !m.HasBody || m.IsVirtual)
                        continue;
                    var mName = m.Name.ToString();
                    if (mName == ".ctor" || mName == ".cctor")
                        continue;
                    if (refs.Contains(m))
                        continue;
                    if (m.MethodSig != null && m.MethodSig.Params.Any(p => p.IsByRef))
                        continue;
                    if (m.CustomAttributes.Any(a => a.AttributeType.Name.ToString() != "MethodImplAttribute"))
                        continue;
                    if (stringLiterals.Contains(mName))
                        continue;
                    dead.Add(m);
                }
            }
            if (dead.Count == 0)
                break;
            foreach (var d in dead)
            {
                if (d.DeclaringType != null && d.DeclaringType.Methods.Remove(d))
                {
                    removed++;
                    deadRemoved++;
                }
            }
        }

        var referencedFields = new HashSet<FieldDef>();
        foreach (var type0 in module.GetTypes())
            foreach (var method0 in type0.Methods)
                if (method0.HasBody)
                    foreach (var instr in method0.Body.Instructions)
                    {
                        if (instr.Operand is IField f && f.ResolveFieldDef() is { } fd)
                        {
                            // a type's own .cctor initializing its field does not keep it alive
                            if (method0.Name.ToString() == ".cctor" && fd.DeclaringType == method0.DeclaringType)
                                continue;
                            referencedFields.Add(fd);
                        }
                    }

        var debug = Environment.GetEnvironmentVariable("PROXYFIX_DEBUG") == "1";
        foreach (var type in module.GetTypes().ToList())
        {
            if (!IsStaticClass(type) || type.NestedTypes.Count > 0)
                continue;
            if (type.Methods.Any(m => m.Name.ToString() != ".cctor"))
            {
                if (debug) Console.Error.WriteLine($"keep {type.FullName}: methods remain");
                continue;
            }
            if (!TrySubstituteCandidateFields(module, type, referencedFields))
            {
                if (debug) Console.Error.WriteLine($"keep {type.FullName}: fields referenced");
                continue;
            }
            if (type.Fields.Any(f => referencedFields.Contains(f)))
            {
                if (debug) Console.Error.WriteLine($"keep {type.FullName}: fields referenced");
                continue;
            }
            if (CollectReferencedTypes(module, ignoreLdtoken: true, excludeType: type).Contains(type))
            {
                if (debug) Console.Error.WriteLine($"keep {type.FullName}: type referenced");
                continue;
            }
            // Only ldtoken (typeof) references remain, e.g. typeof(Helper).Assembly
            // inlined into a caller. Retarget them to the caller's own type:
            // same module/assembly, so .Assembly semantics are unchanged.
            foreach (var liveType in module.GetTypes())
            {
                if (liveType == type)
                    continue;
                foreach (var liveMethod in liveType.Methods)
                {
                    if (!liveMethod.HasBody || liveMethod.DeclaringType == null)
                        continue;
                    foreach (var instr in liveMethod.Body.Instructions)
                    {
                        if (instr.OpCode.Code == Code.Ldtoken &&
                            instr.Operand is ITypeDefOrRef tref && tref.ResolveTypeDef() == type)
                            instr.Operand = liveMethod.DeclaringType;
                    }
                }
            }
            foreach (var m in type.Methods.ToList())
                type.Methods.Remove(m);
            foreach (var f in type.Fields.ToList())
                type.Fields.Remove(f);
            if (type.IsNested && type.DeclaringType != null)
                type.DeclaringType.NestedTypes.Remove(type);
            else
                module.Types.Remove(type);
            removedTypes++;
        }

        removedTypes += RemoveMarkerAndPlaceholderTypes(module);
        return removed;
    }

    // ConfuserEx-injected marker attribute types (invalid names, ctor only)
    // and explicit-layout placeholder structs with no fields/methods are
    // not original code: strip their custom-attribute usages, then delete
    // the types when nothing else references them.
    private static int RemoveMarkerAndPlaceholderTypes(ModuleDefMD module)
    {
        var markers = module.GetTypes().Where(IsMarkerAttributeType).ToList();
        if (markers.Count > 0)
        {
            var markerSet = new HashSet<TypeDef>(markers);
            var holders = new List<IHasCustomAttribute> { module };
            foreach (var type in module.GetTypes())
            {
                holders.Add(type);
                foreach (var f in type.Fields) holders.Add(f);
                foreach (var m in type.Methods)
                {
                    holders.Add(m);
                    foreach (var p in m.Parameters)
                        if (p.HasParamDef) holders.Add(p.ParamDef);
                }
                foreach (var p in type.Properties) holders.Add(p);
                foreach (var e in type.Events) holders.Add(e);
                foreach (var g in type.GenericParameters) holders.Add(g);
                foreach (var m in type.Methods)
                    foreach (var g in m.GenericParameters) holders.Add(g);
            }
            foreach (var holder in holders)
            {
                var attrs = holder.CustomAttributes;
                for (var i = attrs.Count - 1; i >= 0; i--)
                {
                    var target = attrs[i].AttributeType.ResolveTypeDef();
                    if (target != null && markerSet.Contains(target))
                        attrs.RemoveAt(i);
                }
            }
        }

        var stringLiterals = new HashSet<string>();
        foreach (var type in module.GetTypes())
            foreach (var method in type.Methods)
                if (method.HasBody)
                    foreach (var instr in method.Body.Instructions)
                        if (instr.Operand is string s)
                            stringLiterals.Add(s);

        var removed = 0;
        var candidates = module.GetTypes()
            .Where(t => IsMarkerAttributeType(t) || IsPlaceholderStruct(t))
            .ToList();
        foreach (var type in candidates)
        {
            if (type == module.GlobalType)
                continue;
            if (stringLiterals.Contains(type.Name.ToString()))
                continue;
            if (CollectReferencedTypes(module, excludeType: type).Contains(type))
                continue;
            foreach (var m in type.Methods.ToList())
                type.Methods.Remove(m);
            foreach (var f in type.Fields.ToList())
                type.Fields.Remove(f);
            if (type.IsNested && type.DeclaringType != null)
                type.DeclaringType.NestedTypes.Remove(type);
            else
                module.Types.Remove(type);
            removed++;
        }
        return removed;
    }

    private static bool IsMarkerAttributeType(TypeDef t)
    {
        if (t.BaseType == null || t.BaseType.FullName.ToString() != "System.Attribute")
            return false;
        if (!IsInvalidNameLocal(t.Name.ToString()))
            return false;
        if (t.Fields.Count > 1)
            return false;
        return t.Methods.All(m => m.Name.ToString() == ".ctor");
    }

    private static bool IsPlaceholderStruct(TypeDef t) =>
        t.IsValueType && t.Fields.Count == 0 &&
        t.Methods.All(m => m.Name.ToString() == ".ctor" || m.Name.ToString() == ".cctor") &&
        t.Attributes.HasFlag(TypeAttributes.ExplicitLayout);

    private static bool IsInvalidNameLocal(string name) =>
        System.Text.Encoding.UTF8.GetByteCount(name) != name.Length ||
        name.Any(c => "!@#$%^&*()-=+\\,<>".Contains(c));

    private static bool IsStaticClass(TypeDef type) =>
        type.IsClass && type.Attributes.HasFlag(TypeAttributes.Abstract) && type.Attributes.HasFlag(TypeAttributes.Sealed);

    private static bool IsHarmonyPatchType(TypeDef type)
    {
        for (var t = type; t != null; t = t.DeclaringType)
        {
            foreach (var attr in t.CustomAttributes)
            {
                if (attr.AttributeType.Name.ToString().StartsWith("HarmonyPatch"))
                    return true;
            }
        }
        return false;
    }

    // Replace reads of a candidate type's static fields with the exact
    // expression its .cctor used to initialize them (ldnull / const clone /
    // newobj+ldobj for value types), so the type can be removed entirely.
    // Atomic per type: returns false (no changes) if any referenced field
    // cannot be substituted safely. Other than its own .cctor, fields must
    // only be read via ldsfld.
    private static bool TrySubstituteCandidateFields(ModuleDefMD module, TypeDef type, HashSet<FieldDef> referencedFields)
    {
        var liveRefs = new Dictionary<FieldDef, List<(MethodDef method, Instruction instr)>>();
        foreach (var liveType in module.GetTypes())
        {
            foreach (var liveMethod in liveType.Methods)
            {
                if (!liveMethod.HasBody || liveMethod.DeclaringType == null)
                    continue;
                if (liveMethod.DeclaringType.MDToken == type.MDToken)
                    continue;
                foreach (var instr in liveMethod.Body.Instructions)
                {
                    if (instr.Operand is IField f && f.ResolveFieldDef() is { } fd && fd.DeclaringType != null &&
                        fd.DeclaringType.MDToken == type.MDToken)
                    {
                        if (!liveRefs.TryGetValue(fd, out var list))
                            liveRefs[fd] = list = new List<(MethodDef, Instruction)>();
                        list.Add((liveMethod, instr));
                    }
                }
            }
        }
        if (liveRefs.Count == 0)
            return true;

        var cctor = type.Methods.FirstOrDefault(m => m.Name.ToString() == ".cctor" && m.HasBody);
        var initByField = new Dictionary<FieldDef, Instruction>();
        if (cctor != null)
        {
            var instrs = cctor.Body.Instructions;
            if (instrs.Count == 0 || instrs[instrs.Count - 1].OpCode.Code != Code.Ret)
            { if (Environment.GetEnvironmentVariable("PROXYFIX_DEBUG") == "1") Console.Error.WriteLine($"subfail {type.FullName}: cctor-not-ret"); return false; }
            for (var i = 0; i < instrs.Count - 1; i++)
            {
                var push = instrs[i];
                var store = instrs[i + 1];
                if (store.OpCode.Code != Code.Stsfld || store.Operand is not IField sf || sf.ResolveFieldDef() is not { } fd)
                { if (Environment.GetEnvironmentVariable("PROXYFIX_DEBUG") == "1") Console.Error.WriteLine($"subfail {type.FullName}: cctor-store {store}"); return false; }
                if (push.OpCode.Code != Code.Ldnull && push.OpCode.Code != Code.Newobj && !push.OpCode.Code.ToString().StartsWith("Ldc_") && push.OpCode.Code != Code.Ldstr)
                { if (Environment.GetEnvironmentVariable("PROXYFIX_DEBUG") == "1") Console.Error.WriteLine($"subfail {type.FullName}: cctor-push {push}"); return false; }
                initByField[fd] = push;
                i++;
            }
        }

        foreach (var (field, refs) in liveRefs)
        {
            if (refs.Any(r => r.instr.OpCode.Code != Code.Ldsfld))
            { if (Environment.GetEnvironmentVariable("PROXYFIX_DEBUG") == "1") Console.Error.WriteLine($"subfail {type.FullName}: nonldsfld {refs.First(r => r.instr.OpCode.Code != Code.Ldsfld).instr} in {refs.First(r => r.instr.OpCode.Code != Code.Ldsfld).method.FullName}"); return false; }
            if (initByField.TryGetValue(field, out var init))
            {
                if (init.OpCode.Code == Code.Newobj)
                {
                    if (init.Operand is not IMethod ctor || ctor.MethodSig == null || ctor.MethodSig.Params.Count != 0)
                    { if (Environment.GetEnvironmentVariable("PROXYFIX_DEBUG") == "1") Console.Error.WriteLine($"subfail {type.FullName}: newobj-ctor"); return false; }
                    if (!IsValueTypeSig(field.FieldSig.Type) && !IsNullableSig(field.FieldSig.Type))
                    { if (Environment.GetEnvironmentVariable("PROXYFIX_DEBUG") == "1") Console.Error.WriteLine($"subfail {type.FullName}: not-valuetype {field.FieldSig.Type} elem={field.FieldSig.Type.ElementType}"); return false; }
                }
            }
        }

        foreach (var (field, refs) in liveRefs)
        {
            initByField.TryGetValue(field, out var init);
            foreach (var (method, instr) in refs)
            {
                if (init != null && init.OpCode.Code == Code.Newobj && IsValueTypeSig(field.FieldSig.Type))
                {
                    var seq = new List<Instruction>
                    {
                        new Instruction(OpCodes.Newobj, init.Operand),
                        new Instruction(OpCodes.Ldobj, field.FieldSig.Type),
                    };
                    var body = method.Body;
                    foreach (var other in body.Instructions.ToList())
                    {
                        if (other.Operand == instr)
                            other.Operand = seq[0];
                        else if (other.Operand is Instruction[] arr)
                            for (var j = 0; j < arr.Length; j++)
                                if (arr[j] == instr)
                                    arr[j] = seq[0];
                    }
                    foreach (var h in body.ExceptionHandlers)
                    {
                        if (h.TryStart == instr) h.TryStart = seq[0];
                        if (h.HandlerStart == instr) h.HandlerStart = seq[0];
                        if (h.FilterStart == instr) h.FilterStart = seq[0];
                    }
                    var at = body.Instructions.IndexOf(instr);
                    if (at < 0)
                        return false;
                    foreach (var s in seq)
                        body.Instructions.Insert(at++, s);
                    body.Instructions.Remove(instr);
                    body.MaxStack = (ushort)Math.Max((int)body.MaxStack, 4);
                    try { body.SimplifyBranches(); body.UpdateInstructionOffsets(); } catch { }
                }
                else if (init != null)
                {
                    instr.OpCode = init.OpCode;
                    instr.Operand = init.Operand;
                }
                else if (IsValueTypeSig(field.FieldSig.Type))
                {
                    var body = method.Body;
                    var tmp = new Local(field.FieldSig.Type);
                    body.Variables.Add(tmp);
                    var seq = new List<Instruction>
                    {
                        Instruction.Create(OpCodes.Ldloca, tmp),
                        new Instruction(OpCodes.Initobj, field.FieldSig.Type),
                        Instruction.Create(OpCodes.Ldloc, tmp),
                    };
                    foreach (var other in body.Instructions.ToList())
                    {
                        if (other.Operand == instr)
                            other.Operand = seq[0];
                        else if (other.Operand is Instruction[] arr)
                            for (var j = 0; j < arr.Length; j++)
                                if (arr[j] == instr)
                                    arr[j] = seq[0];
                    }
                    foreach (var h in body.ExceptionHandlers)
                    {
                        if (h.TryStart == instr) h.TryStart = seq[0];
                        if (h.HandlerStart == instr) h.HandlerStart = seq[0];
                        if (h.FilterStart == instr) h.FilterStart = seq[0];
                    }
                    var at = body.Instructions.IndexOf(instr);
                    if (at < 0)
                        return false;
                    foreach (var s in seq)
                        body.Instructions.Insert(at++, s);
                    body.Instructions.Remove(instr);
                    body.MaxStack = (ushort)Math.Max((int)body.MaxStack, 4);
                    try { body.SimplifyBranches(); body.UpdateInstructionOffsets(); } catch { }
                }
                else
                {
                    instr.OpCode = OpCodes.Ldnull;
                    instr.Operand = null;
                }
            }
            referencedFields.Remove(field);
        }
        return true;
    }

    private static bool IsValueTypeSig(TypeSig? sig) => sig != null && sig.ElementType switch
    {
        ElementType.ValueType => true,
        ElementType.GenericInst => IsValueTypeSig(((GenericInstSig)sig).GenericType),
        _ => false,
    };

    // Il2Cpp interop declares System.Nullable<T> as a class; a parameterless
    // newobj() is by-value equivalent to the shared readonly default field.
    private static bool IsNullableSig(TypeSig? sig)
    {
        if (sig == null)
            return false;
        var t = sig.RemovePinnedAndModifiers();
        return t is GenericInstSig gis && gis.GenericType.FullName.EndsWith("Nullable`1");
    }

    private static void CollectMethodRefs(object? operand, HashSet<MethodDef> referenced)
    {
        if (operand is IMethod m)
        {
            var def = m.ResolveMethodDef();
            if (def != null)
                referenced.Add(def);
        }
    }

    private static HashSet<TypeDef> CollectReferencedTypes(ModuleDefMD module, bool ignoreLdtoken = false, TypeDef? excludeType = null)
    {
        var set = new HashSet<TypeDef>();
        foreach (var type in module.GetTypes())
        {
            WalkTypeRef(type.BaseType, set);
            foreach (var field in type.Fields)
                WalkTypeSig(field.FieldSig?.Type, set);
            foreach (var method in type.Methods)
            {
                // a candidate type's own remaining (.cctor) methods must not keep it alive
                if (excludeType != null && method.DeclaringType != null && method.DeclaringType.MDToken == excludeType.MDToken)
                    continue;
                WalkMethodSig(method.MethodSig, set);
                if (!method.HasBody)
                    continue;
                foreach (var v in method.Body.Variables)
                    WalkTypeSig(v.Type, set);
                foreach (var instr in method.Body.Instructions)
                {
                    if (ignoreLdtoken && instr.OpCode.Code == Code.Ldtoken)
                        continue;
                    WalkOperand(instr.Operand, set);
                }
                foreach (var h in method.Body.ExceptionHandlers)
                    WalkTypeRef(h.CatchType, set);
            }
        }
        return set;
    }

    private static void WalkOperand(object? operand, HashSet<TypeDef> set)
    {
        switch (operand)
        {
            case null:
                break;
            case TypeSig ts:
                WalkTypeSig(ts, set); break;
            case MethodSig ms:
                WalkMethodSig(ms, set); break;
            case IMethod m:
                WalkTypeRef(m.DeclaringType as ITypeDefOrRef, set);
                WalkMethodSig(m.MethodSig, set);
                if (m is MethodSpec spec && spec.GenericInstMethodSig != null)
                    foreach (var ga in spec.GenericInstMethodSig.GenericArguments)
                        WalkTypeSig(ga, set);
                break;
            case IField f:
                WalkTypeRef(f.DeclaringType as ITypeDefOrRef, set);
                WalkTypeSig(f.FieldSig?.Type, set);
                break;
            case ITypeDefOrRef t:
                WalkTypeRef(t, set); break;
        }
    }

    private static void WalkTypeRef(ITypeDefOrRef? t, HashSet<TypeDef> set)
    {
        if (t == null)
            return;
        var def = t.ResolveTypeDef();
        if (def != null)
            set.Add(def);
        if (t is TypeSpec ts)
            WalkTypeSig(ts.TypeSig, set);
    }

    private static void WalkMethodSig(MethodSig? sig, HashSet<TypeDef> set)
    {
        if (sig == null)
            return;
        WalkTypeSig(sig.RetType, set);
        foreach (var p in sig.Params)
            WalkTypeSig(p, set);
        if (sig.ParamsAfterSentinel != null)
            foreach (var p in sig.ParamsAfterSentinel)
                WalkTypeSig(p, set);
    }

    private static void WalkTypeSig(TypeSig? sig, HashSet<TypeDef> set)
    {
        if (sig == null)
            return;
        switch (sig.ElementType)
        {
            case ElementType.Class:
            case ElementType.ValueType:
                var def = sig.ToTypeDefOrRef()?.ResolveTypeDef();
                if (def != null)
                    set.Add(def);
                break;
            case ElementType.GenericInst:
                var gis = (GenericInstSig)sig;
                WalkTypeSig(gis.GenericType, set);
                foreach (var ga in gis.GenericArguments)
                    WalkTypeSig(ga, set);
                break;
            case ElementType.FnPtr:
                WalkMethodSig(((FnPtrSig)sig).MethodSig, set);
                break;
            case ElementType.Var:
            case ElementType.MVar:
                break;
            default:
                if (sig.Next != null && !ReferenceEquals(sig.Next, sig))
                    WalkTypeSig(sig.Next, set);
                break;
        }
    }

    // Generic-argument substitution for cloned operands.
    // Type (Var) args substitute in signatures/field types/declaring types;
    // method (MVar) args substitute only in standalone types and in the
    // GenericInstMethodSig arguments, never in a called method's own signature.
    private sealed class Substitutor
    {
        private readonly IList<TypeSig>? typeArgs;
        private readonly IList<TypeSig>? methodArgs;

        public Substitutor(IList<TypeSig>? typeArgs, IList<TypeSig>? methodArgs)
        {
            this.typeArgs = typeArgs;
            this.methodArgs = methodArgs;
        }

        public TypeSig SubBoth(TypeSig type) => Sub(type, true, true);
        public TypeSig SubTypeOnly(TypeSig type) => Sub(type, true, false);

        public TypeSig Sub(TypeSig? type, bool useType, bool useMethod)
        {
            if (type == null)
                return type!;
            switch (type.ElementType)
            {
                case ElementType.Var:
                    if (useType && typeArgs != null && type is GenericSig gs && gs.Number < (uint)typeArgs.Count)
                        return typeArgs[(int)gs.Number];
                    return type;
                case ElementType.MVar:
                    if (useMethod && methodArgs != null && type is GenericSig gm && gm.Number < (uint)methodArgs.Count)
                        return methodArgs[(int)gm.Number];
                    return type;
                case ElementType.Ptr:
                    return Changed(type, Sub(type.Next, useType, useMethod), n => new PtrSig(n));
                case ElementType.ByRef:
                    return Changed(type, Sub(type.Next, useType, useMethod), n => new ByRefSig(n));
                case ElementType.SZArray:
                    return Changed(type, Sub(type.Next, useType, useMethod), n => new SZArraySig(n));
                case ElementType.Pinned:
                    return Changed(type, Sub(type.Next, useType, useMethod), n => new PinnedSig(n));
                case ElementType.Array:
                    var ary = (ArraySig)type;
                    return Changed(type, Sub(type.Next, useType, useMethod),
                        n => new ArraySig(n, ary.Rank, ary.Sizes, ary.LowerBounds));
                case ElementType.ValueArray:
                    var va = (ValueArraySig)type;
                    return Changed(type, Sub(type.Next, useType, useMethod), n => new ValueArraySig(n, va.Size));
                case ElementType.Module:
                    var mo = (ModuleSig)type;
                    return Changed(type, Sub(type.Next, useType, useMethod), n => new ModuleSig(mo.Index, n));
                case ElementType.CModReqd:
                    var mr = (ModifierSig)type;
                    return Changed(type, Sub(type.Next, useType, useMethod), n => new CModReqdSig(mr.Modifier, n));
                case ElementType.CModOpt:
                    var mc = (ModifierSig)type;
                    return Changed(type, Sub(type.Next, useType, useMethod), n => new CModOptSig(mc.Modifier, n));
                case ElementType.GenericInst:
                    var gis = (GenericInstSig)type;
                    var newGen = Sub(gis.GenericType, useType, useMethod) as ClassOrValueTypeSig;
                    var newArgs = gis.GenericArguments.Select(a => Sub(a, useType, useMethod)).ToList();
                    if (newGen == gis.GenericType && newArgs.SequenceEqual(gis.GenericArguments))
                        return type;
                    var ng = new GenericInstSig(newGen, (uint)newArgs.Count);
                    foreach (var a in newArgs)
                        ng.GenericArguments.Add(a);
                    return ng;
                case ElementType.FnPtr:
                    var fp = (FnPtrSig)type;
                    var nms = SubMethodSig(fp.MethodSig, useType, useMethod);
                    return nms == fp.MethodSig ? type : new FnPtrSig(nms);
                default:
                    return type;
            }
        }

        private static TypeSig Changed(TypeSig orig, TypeSig next, Func<TypeSig, TypeSig> make) =>
            ReferenceEquals(next, orig.Next) || Equals(next, orig.Next) ? orig : make(next);

        public MethodSig SubBoth(MethodSig sig) => SubMethodSig(sig, true, true);

        public MethodSig SubMethodSig(MethodSig? sig, bool useType, bool useMethod)
        {
            if (sig == null)
                return sig!;
            var newRet = Sub(sig.RetType, useType, useMethod);
            var newParams = sig.Params.Select(p => Sub(p, useType, useMethod)).ToList();
            var changed = !ReferenceEquals(newRet, sig.RetType) || !newParams.SequenceEqual(sig.Params);
            List<TypeSig>? newAfter = null;
            if (sig.ParamsAfterSentinel != null)
            {
                newAfter = sig.ParamsAfterSentinel.Select(p => Sub(p, useType, useMethod)).ToList();
                changed |= !newAfter.SequenceEqual(sig.ParamsAfterSentinel);
            }
            if (!changed)
                return sig;
            var ns = new MethodSig(sig.GetCallingConvention())
            {
                RetType = newRet,
                GenParamCount = sig.GenParamCount,
            };
            foreach (var p in newParams)
                ns.Params.Add(p);
            if (newAfter != null)
                ns.ParamsAfterSentinel = newAfter;
            return ns;
        }

        public GenericInstMethodSig SubGenericInst(GenericInstMethodSig sig)
        {
            var args = sig.GenericArguments.Select(a => Sub(a, true, true)).ToList();
            if (args.SequenceEqual(sig.GenericArguments))
                return sig;
            var ns = new GenericInstMethodSig();
            foreach (var a in args)
                ns.GenericArguments.Add(a);
            return ns;
        }

        public FieldSig SubFieldSig(FieldSig sig)
        {
            var nt = Sub(sig.Type, true, false);
            return ReferenceEquals(nt, sig.Type) || Equals(nt, sig.Type) ? sig : new FieldSig(nt);
        }

        public ITypeDefOrRef SubTypeRef(ITypeDefOrRef t)
        {
            if (t is TypeSpec ts)
            {
                var ns = SubBoth(ts.TypeSig);
                return ReferenceEquals(ns, ts.TypeSig) ? t : new TypeSpecUser(ns);
            }
            return t;
        }

        public IMethod SubMethod(IMethod m)
        {
            if (m is MethodSpec spec)
            {
                var nm = SubMethodDefOrRef(spec.Method);
                var ng = spec.GenericInstMethodSig == null ? null : SubGenericInst(spec.GenericInstMethodSig);
                if (nm == spec.Method && ng == spec.GenericInstMethodSig)
                    return spec;
                return new MethodSpecUser(nm, ng ?? new GenericInstMethodSig());
            }
            if (m is IMethodDefOrRef mdr)
                return SubMethodDefOrRef(mdr);
            return m;
        }

        private IMethodDefOrRef SubMethodDefOrRef(IMethodDefOrRef mdr)
        {
            if (mdr == null || mdr.MethodSig == null)
                return mdr!;
            var ns = SubMethodSig(mdr.MethodSig, true, false);
            var nd = mdr.DeclaringType == null ? null : SubTypeRef(mdr.DeclaringType);
            if (ns == mdr.MethodSig && ReferenceEquals(nd, mdr.DeclaringType))
                return mdr;
            var mod = nd?.Module;
            if (mod == null)
                return mdr;
            return new MemberRefUser(mod, mdr.Name, ns, nd);
        }

        public IField SubField(IField f)
        {
            if (f == null || f.FieldSig == null)
                return f!;
            var ns = SubFieldSig(f.FieldSig);
            var nd = f.DeclaringType == null ? null : SubTypeRef(f.DeclaringType);
            if (ns == f.FieldSig && ReferenceEquals(nd, f.DeclaringType))
                return f;
            var mod = nd?.Module;
            if (mod == null)
                return f;
            return new MemberRefUser(mod, f.Name, ns, nd);
        }
    }
}

