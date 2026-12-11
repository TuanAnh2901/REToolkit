using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace UnConfuserEx.Protections.Renamer
{
    internal class TypeInfo
    {
        private readonly TypeDef Type;
        public string OriginalName;
        public string NewName;

        public Dictionary<UTF8String, string> FieldNames = new();
        public Dictionary<UTF8String, string> MethodNames = new();
        public Dictionary<UTF8String, string> PropNames = new();
        public Dictionary<UTF8String, string> GenericParamNames = new();

        private readonly HashSet<string> usedTypeFullNames;
        private readonly HashSet<string> usedMemberNames = new();
        private string? shape; // LZMA shape classification, if any
        private readonly bool isDisplayClass;
        private readonly bool isDelegateCache;

        public TypeInfo(TypeDef type, HashSet<string>? usedTypeFullNames = null)
        {
            Type = type;
            OriginalName = type.Name;
            NewName = OriginalName;
            this.usedTypeFullNames = usedTypeFullNames ?? new HashSet<string>();

            foreach (var m in type.Methods)
                if (!Utils.IsInvalidName(m.Name.ToString()))
                    usedMemberNames.Add(m.Name.ToString());
            foreach (var f in type.Fields)
                if (!Utils.IsInvalidName(f.Name.ToString()))
                    usedMemberNames.Add(f.Name.ToString());

            shape = Classify(type);

            var compilerGenerated = type.CustomAttributes.Any(a => a.AttributeType.Name.ToString() == "CompilerGeneratedAttribute");
            var selfStatic = type.Fields.Any(f => f.IsStatic && f.FieldSig.Type.ToTypeDefOrRef()?.ResolveTypeDef() == type);
            isDisplayClass = compilerGenerated && type.IsNested && type.Attributes.HasFlag(TypeAttributes.Sealed) && type.Interfaces.Count == 0;
            isDelegateCache = isDisplayClass && selfStatic;

            RenameGenericParameters();
            RenameFields();
            RenameMethods();
            RenameProperties();

            if (Utils.IsInvalidName(OriginalName))
            {
                NewName = InferTypeName() ?? TypeRenamer.GetRenamer(type).Generate();
                if (type.HasGenericParameters)
                    NewName += "`" + Type.GenericParameters.Count;
                NewName = DedupTypeName(NewName);
                type.Name = NewName;
            }
            usedTypeFullNames.Add(FullNameOf(type));
        }

        private static string FullNameOf(TypeDef t)
        {
            var prefix = t.DeclaringType != null
                ? t.DeclaringType.FullName + "/"
                : (string.IsNullOrEmpty(t.Namespace.ToString()) ? "" : t.Namespace.ToString() + ".");
            return prefix + t.Name.ToString();
        }

        private string DedupTypeName(string name)
        {
            var candidate = name;
            var n = 2;
            while (usedTypeFullNames.Contains(FullNameWith(name)))
                candidate = name + n++;
            name = candidate;
            return name;
        }

        private string FullNameWith(string simpleName)
        {
            var prefix = Type.DeclaringType != null
                ? Type.DeclaringType.FullName + "/"
                : (string.IsNullOrEmpty(Type.Namespace.ToString()) ? "" : Type.Namespace.ToString() + ".");
            return prefix + simpleName;
        }

        private string DedupMemberName(string name)
        {
            var candidate = name;
            var n = 2;
            while (usedMemberNames.Contains(candidate))
                candidate = name + n++;
            usedMemberNames.Add(candidate);
            return candidate;
        }

        // ---------------- inferred type names ----------------

        private string? InferTypeName()
        {
            if (OriginalName == "<Module>")
                return "RuntimeModule";
            switch (shape)
            {
                case "RangeDecoder": return "RangeDecoder";
                case "BitTreeDecoder": return "BitTreeDecoder";
                case "BitDecoder": return "BitDecoder";
                case "Decoder": return "Decoder";
                case "LenDecoder": return "LenDecoder";
                case "LiteralDecoder": return "LiteralDecoder";
                case "LiteralSubDecoder": return "Decoder";
                case "OutWindow": return "OutWindow";
                case "State": return "State";
            }
            if (isDisplayClass)
                return isDelegateCache ? "DelegateCache" : "DisplayClass";
            if (IsStaticClass(Type))
            {
                var dominant = DominantExternalTypeName();
                if (dominant != null)
                    return dominant + "Helper";
            }
            return null;
        }

        private string? DominantExternalTypeName()
        {
            var counts = new Dictionary<string, int>();
            void Bump(ITypeDefOrRef? t)
            {
                if (t == null)
                    return;
                var def = t.ResolveTypeDef();
                if (def == null || def.Module == Type.Module)
                    return;
                var simple = def.Name.ToString();
                var tick = simple.IndexOf('`');
                if (tick > 0)
                    simple = simple.Substring(0, tick);
                if (simple.Length == 0 || Utils.IsInvalidName(simple))
                    return;
                counts[simple] = counts.TryGetValue(simple, out var c) ? c + 1 : 1;
            }
            void BumpSig(TypeSig? s)
            {
                if (s == null)
                    return;
                switch (s.ElementType)
                {
                    case ElementType.Class:
                    case ElementType.ValueType:
                        Bump(s.ToTypeDefOrRef()); break;
                    case ElementType.GenericInst:
                        var gis = (GenericInstSig)s;
                        Bump(gis.GenericType as ITypeDefOrRef);
                        foreach (var a in gis.GenericArguments) BumpSig(a);
                        break;
                    default:
                        if (s.Next != null && !ReferenceEquals(s.Next, s)) BumpSig(s.Next);
                        break;
                }
            }
            foreach (var m in Type.Methods)
            {
                BumpSig(m.MethodSig?.RetType);
                if (m.MethodSig != null)
                    foreach (var p in m.MethodSig.Params) BumpSig(p);
                if (!m.HasBody) continue;
                foreach (var instr in m.Body.Instructions)
                {
                    if (instr.Operand is IMethod mm) Bump(mm.DeclaringType as ITypeDefOrRef);
                    else if (instr.Operand is IField ff) Bump(ff.DeclaringType as ITypeDefOrRef);
                    else if (instr.Operand is TypeSig ts) BumpSig(ts);
                    else if (instr.Operand is ITypeDefOrRef tt) Bump(tt);
                }
            }
            foreach (var f in Type.Fields) BumpSig(f.FieldSig?.Type);
            if (counts.Count == 0) return null;
            return counts.OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key).First().Key;
        }

        // ---------------- fields ----------------

        private void RenameFields()
        {
            var paramNames = FieldsAssignedFromParams();
            var getterAssignNames = FieldsAssignedFromGetters();
            var timerFieldTokens = TimerFieldTokens();
            var fallbackCount = 0;
            var outWindowUintSeen = 0;
            var decBitArraySeen = 0;
            var decLenSeen = 0;
            var decUintSeen = 0;

            foreach (var field in Type.Fields)
            {
                if (!Utils.IsInvalidName(field.Name.ToString()))
                    continue;
                var original = field.Name;
                string? newName = null;

                if (paramNames.TryGetValue((int)field.MDToken.Raw, out var fromParam))
                {
                    newName = DedupMemberName(PascalCase(fromParam));
                }
                else if (shape == "BitDecoder")
                {
                    newName = DedupMemberName("Prob");
                }
                else if (shape == "BitTreeDecoder")
                {
                    newName = DedupMemberName(field.FieldSig.Type.ElementType == ElementType.SZArray ? "Models" : "NumBitLevels");
                }
                else if (shape == "RangeDecoder")
                {
                    newName = DedupMemberName(RangeDecoderFieldName(field) ?? ("Field" + fallbackCount++));
                }
                else if (shape == "LenDecoder")
                {
                    var idx = Type.Fields.IndexOf(field);
                    var names = new[] { "LowCoder", "MidCoder", "Choice", "Choice2", "HighCoder", "NumPosStates" };
                    newName = DedupMemberName(idx < names.Length ? names[idx] : "Field" + fallbackCount++);
                }
                else if (shape == "LiteralDecoder")
                {
                    if (field.FieldSig.Type.ElementType == ElementType.SZArray)
                        newName = DedupMemberName("Coders");
                    else if (field.FieldSig.Type.ElementType == ElementType.U4)
                        newName = DedupMemberName("PosMask");
                    else
                        newName = DedupMemberName("Field" + fallbackCount++);
                }
                else if (shape == "OutWindow")
                {
                    newName = DedupMemberName(field.FieldSig.Type.ElementType switch
                    {
                        ElementType.SZArray => "Buffer",
                        ElementType.Class => "Stream",
                        ElementType.U4 => outWindowUintSeen++ == 0 ? "Pos" : "StreamPos",
                        _ => "Field" + fallbackCount++,
                    });
                }
                else if (shape == "LiteralSubDecoder")
                {
                    newName = DedupMemberName("Probs");
                }
                else if (shape == "State")
                {
                    newName = DedupMemberName("_State");
                }
                else if (shape == "Decoder")
                {
                    newName = DedupMemberName(DecoderFieldName(field, ref decBitArraySeen, ref decLenSeen, ref decUintSeen) ?? ("Field" + fallbackCount++));
                }
                else if (OriginalName == "<Module>" && field.IsStatic && field.FieldSig.Type.ElementType == ElementType.SZArray)
                {
                    newName = DedupMemberName("EncryptedResourcesData");
                }
                else if (getterAssignNames.TryGetValue((int)field.MDToken.Raw, out var fromGetter))
                {
                    newName = DedupMemberName(PascalCase(fromGetter));
                }
                else if (timerFieldTokens.Contains((int)field.MDToken.Raw))
                {
                    newName = DedupMemberName("Timer");
                }
                else if (field.FieldSig.Type.ToTypeDefOrRef()?.ResolveTypeDef() == Type)
                {
                    newName = DedupMemberName("Instance");
                }
                else if (FieldNameFromType(field) is { } fromType)
                {
                    newName = DedupMemberName(fromType);
                }
                else
                {
                    newName = DedupMemberName("Field" + fallbackCount++);
                }

                FieldNames[original] = newName;
                field.Name = newName;
            }
        }

        // LZMA Decoder fields by category (SevenZip.Compression.LZMA.Decoder layout).
        private static string? DecoderFieldName(FieldDef field, ref int bitArraySeen, ref int lenSeen, ref int uintSeen)
        {
            var sig = field.FieldSig.Type;
            var elemType = sig.ElementType == ElementType.SZArray ? sig.Next?.ToTypeDefOrRef()?.ResolveTypeDef() : sig.ToTypeDefOrRef()?.ResolveTypeDef();
            var elemShape = elemType != null ? Classify(elemType) : null;

            if (sig.ElementType == ElementType.SZArray && elemType != null && IsSingleUintStruct(elemType))
            {
                var names = new[] { "IsMatchDecoders", "IsRep0LongDecoders", "IsRepDecoders", "IsRepG0Decoders", "IsRepG1Decoders", "IsRepG2Decoders", "PosDecoders" };
                var idx = bitArraySeen++;
                return idx < names.Length ? names[idx] : null;
            }
            if (sig.ElementType == ElementType.SZArray && elemShape == "BitTreeDecoder")
                return "PosSlotDecoder";
            if (elemShape == "BitTreeDecoder") return "PosAlignDecoder";
            if (elemShape == "LenDecoder") return lenSeen++ == 0 ? "LenDecoder" : "RepLenDecoder";
            if (elemShape == "LiteralDecoder") return "LiteralDecoder";
            if (elemShape == "OutWindow") return "OutWindow";
            if (elemShape == "RangeDecoder") return "RangeDecoder";
            if (sig.ElementType == ElementType.Boolean) return "_solid";
            if (sig.ElementType == ElementType.U4)
            {
                var names = new[] { "DictionarySize", "DictionarySizeCheck", "PosStateMask" };
                var idx = uintSeen++;
                return idx < names.Length ? names[idx] : null;
            }
            return null;
        }

        // Fields stored directly from a property getter call:
        // call get_X ; stfld F   ->   field named X (e.g. ManualLogSource <- base.Log)
        private Dictionary<int, string> FieldsAssignedFromGetters()
        {
            var result = new Dictionary<int, string>();
            foreach (var method in Type.Methods)
            {
                if (!method.HasBody) continue;
                var instrs = method.Body.Instructions;
                for (var i = 0; i + 1 < instrs.Count; i++)
                {
                    if (instrs[i + 1].OpCode.Code is not (Code.Stfld or Code.Stsfld))
                        continue;
                    if (instrs[i].Operand is not IMethod called)
                        continue;
                    var mName = called.Name.ToString();
                    if (!mName.StartsWith("get_") || mName.Length <= 4)
                        continue;
                    var propName = mName.Substring(4);
                    if (Utils.IsInvalidName(propName))
                        continue;
                    if (instrs[i + 1].Operand is IField f && f.ResolveFieldDef() is { } fd && !result.ContainsKey((int)fd.MDToken.Raw))
                        result[(int)fd.MDToken.Raw] = propName;
                }
            }
            return result;
        }

        // float fields decremented by Time.deltaTime in some method of this type
        private HashSet<int> TimerFieldTokens()
        {
            var result = new HashSet<int>();
            foreach (var method in Type.Methods)
            {
                if (!method.HasBody) continue;
                var instrs = method.Body.Instructions;
                var hasDelta = instrs.Any(i => i.Operand is IMethod mm && mm.Name.ToString() == "get_deltaTime");
                if (!hasDelta) continue;
                foreach (var instr in instrs)
                {
                    if (instr.Operand is IField f && f.ResolveFieldDef() is { } fd &&
                        fd.FieldSig.Type.ElementType == ElementType.R4)
                        result.Add((int)fd.MDToken.Raw);
                }
            }
            return result;
        }

        private static string? SimpleTypeName(TypeSig? sig)
        {
            if (sig == null)
                return null;
            switch (sig.ElementType)
            {
                case ElementType.Class:
                case ElementType.ValueType:
                    var n = sig.ToTypeDefOrRef()?.Name.ToString();
                    if (n == null) return null;
                    var tick = n.IndexOf('`');
                    return tick > 0 ? n.Substring(0, tick) : n;
                case ElementType.GenericInst:
                    var full = ((GenericInstSig)sig).GenericType.FullName.ToString();
                    var dot = full.LastIndexOf('.');
                    var simple = dot >= 0 ? full.Substring(dot + 1) : full;
                    var tick2 = simple.IndexOf('`');
                    return tick2 > 0 ? simple.Substring(0, tick2) : simple;
                case ElementType.SZArray:
                    var elem = SimpleTypeName(sig.Next);
                    return elem == null ? null : elem + "Array";
                default:
                    return null;
            }
        }

        private static string? FieldNameFromType(FieldDef field)
        {
            var simple = SimpleTypeName(field.FieldSig.Type);
            if (simple == null || simple.Length == 0)
                return null;
            var primitives = new HashSet<string> { "Single", "Double", "Int32", "Int64", "UInt32", "UInt64", "Int16", "UInt16", "Boolean", "Byte", "SByte", "Char", "String", "Object", "IntPtr", "UIntPtr" };
            if (primitives.Contains(simple))
                return null;
            return char.ToLowerInvariant(simple[0]) + simple.Substring(1);
        }

        private string? RangeDecoderFieldName(FieldDef field)
        {
            foreach (var method in Type.Methods)
            {
                if (!method.HasBody) continue;
                var instrs = method.Body.Instructions;
                for (var i = 1; i < instrs.Count; i++)
                {
                    if (instrs[i].OpCode.Code != Code.Stfld || instrs[i].Operand is not IField f || f.ResolveFieldDef() != field)
                        continue;
                    var prev = instrs[i - 1];
                    if (prev.OpCode.Code == Code.Ldnull) continue;
                    if (prev.IsLdcI4())
                    {
                        var v = prev.GetLdcI4Value();
                        if (v == 0) return "Code";
                        if (v == -1) return "Range";
                    }
                }
            }
            if (field.FieldSig.Type.FullName == "System.IO.Stream") return "Stream";
            return null;
        }

        // Fields assigned directly from a (validly named) parameter:
        // ldarg.N ; stfld F   (adjacent). Covers ctor and Init-style methods.
        // Keyed by field token: ResolveFieldDef may return a different
        // wrapper object than the one in Type.Fields.
        private Dictionary<int, string> FieldsAssignedFromParams()
        {
            var result = new Dictionary<int, string>();
            foreach (var method in Type.Methods)
            {
                if (!method.HasBody) continue;
                var instrs = method.Body.Instructions;
                for (var i = 0; i + 1 < instrs.Count; i++)
                {
                    if (instrs[i + 1].OpCode.Code != Code.Stfld)
                        continue;
                    var param = LdargParameter(method, instrs[i]);
                    if (param == null || !param.HasParamDef)
                        continue;
                    var pName = param.Name.ToString();
                    if (pName.Length == 0 || Utils.IsInvalidName(pName))
                        continue;
                    if (instrs[i + 1].Operand is IField f && f.ResolveFieldDef() is { } fd && !result.ContainsKey((int)fd.MDToken.Raw))
                        result[(int)fd.MDToken.Raw] = pName;
                }
            }
            return result;
        }

        private static Parameter? LdargParameter(MethodDef method, Instruction instr)
        {
            if (instr.Operand is Parameter p)
                return p;
            var code = instr.OpCode.Code;
            int idx;
            if (code is Code.Ldarg_0 or Code.Ldarg_1 or Code.Ldarg_2 or Code.Ldarg_3)
                idx = (int)(code - Code.Ldarg_0);
            else
                return null;
            return idx < method.Parameters.Count ? method.Parameters[idx] : null;
        }

        private static string PascalCase(string name)
        {
            var s = name.TrimStart('_');
            if (s.Length == 0) return s;
            // stage: numBitLevels -> NumBitLevels, dictionarySize -> DictionarySize
            var parts = s.Split('_');
            var sb = new StringBuilder();
            foreach (var part in parts)
            {
                if (part.Length == 0) continue;
                sb.Append(char.ToUpperInvariant(part[0]));
                if (part.Length > 1) sb.Append(part.Substring(1));
            }
            return sb.ToString();
        }

        // ---------------- methods ----------------

        private void RenameMethods()
        {
            var staticCount = 0;
            var count = 0;
            var bitTreeInstanceDecodes = 0;
            var outWindowVoids = 0;
            var stateUpdates = 0;

            foreach (var method in Type.Methods)
            {
                if (Utils.IsInvalidName(method.Name.ToString()))
                {
                    var original = method.Name;
                    string? newName = null;

                    if (method.ImplMap != null)
                    {
                        newName = method.ImplMap.Name;
                    }
                    else
                    {
                        newName = InferMethodName(method, ref bitTreeInstanceDecodes, ref outWindowVoids, ref stateUpdates);
                        if (newName == null)
                            newName = SingleForwardName(method);
                    }
                    if (newName == null)
                        newName = method.IsStatic ? "StaticMethod" + staticCount++ : "Method" + count++;

                    newName = DedupMemberName(newName);
                    MethodNames[original] = newName;
                    method.Name = newName;
                }
                var paramCount = 0;
                foreach (var param in method.Parameters)
                {
                    if (param.Name == "")
                    {
                        if (!param.HasParamDef)
                            param.CreateParamDef();
                        param.ParamDef.Name = "A_" + paramCount++;
                    }
                }

                if (method.HasGenericParameters)
                {
                    if (method.GenericParameters.Count == 1)
                    {
                        method.GenericParameters[0].Name = "T";
                    }
                    else
                    {
                        var genericParamCount = 0;
                        foreach (var param in method.GenericParameters)
                        {
                            param.Name = "T" + genericParamCount++;
                        }
                    }
                }
            }
        }

        private string? InferMethodName(MethodDef method, ref int bitTreeInstanceDecodes, ref int outWindowVoids, ref int stateUpdates)
        {
            var sig = method.MethodSig;
            if (sig == null || !method.HasBody)
                return null;
            var ret = sig.RetType;
            bool RetIs(string full) => ret != null && ret.FullName == full;
            bool ParamIs(int i, string full) => sig.Params.Count > i && sig.Params[i].FullName == full;
            bool ParamIsRangeDecoder(int i) =>
                sig.Params.Count > i && sig.Params[i].ToTypeDefOrRef()?.ResolveTypeDef() is { } pd && Classify(pd) == "RangeDecoder";
            var instrs = method.Body.Instructions;

            foreach (var attr in method.CustomAttributes)
            {
                var an = attr.AttributeType.Name.ToString();
                if (an.StartsWith("HarmonyPrefix")) return "Prefix";
                if (an.StartsWith("HarmonyPostfix")) return "Postfix";
                if (an.StartsWith("HarmonyFinalizer")) return "Finalizer";
                if (an.StartsWith("HarmonyTranspiler")) return "Transpiler";
            }

            if (isDisplayClass)
            {
                var lastCall = instrs.LastOrDefault(i =>
                    (i.OpCode.Code is Code.Call or Code.Callvirt or Code.Newobj) && i.Operand is IMethod);
                if (lastCall?.Operand is IMethod target)
                {
                    var tName = target.Name.ToString();
                    if (tName.StartsWith("get_") && tName.Length > 4) tName = tName.Substring(4);
                    else if (tName.StartsWith("op_")) tName = tName.Substring(3);
                    var tick = tName.IndexOf('`');
                    if (tick > 0) tName = tName.Substring(0, tick);
                    if (tName.Length > 0 && !Utils.IsInvalidName(tName))
                        return tName;
                }
            }

            var callNames = new HashSet<string>(instrs
                .Where(i => i.Operand is IMethod)
                .Select(i => ((IMethod)i.Operand!).Name.ToString()));
            if (callNames.Contains("OverlapCircleAll") && callNames.Contains("TakeDamage"))
                return "DamageInRadius";

            switch (shape)
            {
                case "BitDecoder":
                    if (method.IsStatic) break;
                    if (sig.Params.Count == 0 && RetIs("System.Void") && instrs.Any(i => i.IsLdcI4() && i.GetLdcI4Value() == 1024))
                        return "Init";
                    if (sig.Params.Count == 1 && RetIs("System.UInt32") && ParamIsRangeDecoder(0))
                        return "DecodeWithSubRange";
                    break;
                case "RangeDecoder":
                    if (sig.Params.Count == 1 && RetIs("System.Void") && ParamIs(0, "System.IO.Stream"))
                        return "Init";
                    if (sig.Params.Count == 0 && RetIs("System.Void"))
                    {
                        var assignsNull = instrs.Zip(instrs.Skip(1), (a, b) =>
                            a.OpCode.Code == Code.Ldnull && b.OpCode.Code == Code.Stfld).Any(x => x);
                        return assignsNull ? "ReleaseStream" : "Normalize";
                    }
                    if (sig.Params.Count == 1 && RetIs("System.UInt32") && ParamIs(0, "System.Int32"))
                        return "DecodeWithSubRange";
                    break;
                case "BitTreeDecoder":
                    if (sig.Params.Count == 0 && RetIs("System.Void"))
                        return "Init";
                    if (!method.IsStatic && sig.Params.Count == 1 && RetIs("System.UInt32") && ParamIsRangeDecoder(0))
                        return ++bitTreeInstanceDecodes == 1 ? "Decode" : "DecodeWithSubRange";
                    if (method.IsStatic && sig.Params.Count == 4 && RetIs("System.UInt32"))
                        return "DecodeWithSubRange";
                    break;
                case "LenDecoder":
                    if (sig.Params.Count == 1 && RetIs("System.Void") && ParamIs(0, "System.UInt32"))
                        return "Init";
                    if (sig.Params.Count == 0 && RetIs("System.Void"))
                        return "Reset";
                    if (sig.Params.Count == 2 && RetIs("System.UInt32") && ParamIsRangeDecoder(0))
                        return "DecodeWithSubRange";
                    break;
                case "LiteralSubDecoder":
                    if (sig.Params.Count == 0 && RetIs("System.Void") && instrs.Any(i => i.OpCode.Code == Code.Newarr) && instrs.Any(i => i.IsLdcI4() && i.GetLdcI4Value() == 768))
                        return "Init";
                    if (sig.Params.Count == 0 && RetIs("System.Void"))
                        return "Reset";
                    if (sig.Params.Count == 1 && RetIs("System.Byte") && ParamIsRangeDecoder(0))
                        return "DecodeNormal";
                    if (sig.Params.Count == 2 && RetIs("System.Byte") && ParamIsRangeDecoder(0) && ParamIs(1, "System.Byte"))
                        return "DecodeWithMatchByte";
                    break;
                case "LiteralDecoder":
                    if (sig.Params.Count == 2 && RetIs("System.Void"))
                        return "Init";
                    if (sig.Params.Count == 0 && RetIs("System.Void"))
                        return "Reset";
                    if (sig.Params.Count == 2 && RetIs("System.UInt32"))
                        return "GetIndex";
                    if (sig.Params.Count == 3 && RetIs("System.Byte") && ParamIsRangeDecoder(0))
                        return "DecodeNormal";
                    if (sig.Params.Count == 4 && RetIs("System.Byte") && ParamIsRangeDecoder(0))
                        return "DecodeWithMatchByte";
                    break;
                case "OutWindow":
                    if (sig.Params.Count == 1 && RetIs("System.Void") && ParamIs(0, "System.UInt32"))
                        return "SetWindowSize";
                    if (sig.Params.Count == 2 && RetIs("System.Void") && ParamIs(0, "System.IO.Stream"))
                        return "Init";
                    if (sig.Params.Count == 0 && RetIs("System.Void"))
                    {
                        var writesStream = instrs.Any(i => i.Operand is IMethod mm && mm.Name.ToString() == "Write" && mm.DeclaringType != null && mm.DeclaringType.FullName == "System.IO.Stream");
                        return writesStream ? "Flush" : (++outWindowVoids == 1 ? "ReleaseStream" : "Flush");
                    }
                    if (sig.Params.Count == 2 && RetIs("System.Void"))
                        return "CopyMatch";
                    if (sig.Params.Count == 1 && RetIs("System.Void") && ParamIs(0, "System.Byte"))
                        return "WriteByte";
                    if (sig.Params.Count == 1 && RetIs("System.Byte"))
                        return "GetByte";
                    break;
                case "Decoder":
                    if (sig.Params.Count == 4 && RetIs("System.Void") && ParamIs(0, "System.IO.Stream") && ParamIs(1, "System.IO.Stream"))
                        return "Code";
                    if (sig.Params.Count == 2 && RetIs("System.Void") && ParamIs(0, "System.IO.Stream") && ParamIs(1, "System.IO.Stream"))
                        return "Init";
                    if (sig.Params.Count == 1 && RetIs("System.Void") && sig.Params[0].ElementType == ElementType.SZArray)
                        return "SetDecoderProperties";
                    if (method.IsStatic && sig.Params.Count == 1 && RetIs("System.UInt32") && ParamIs(0, "System.UInt32"))
                        return "GetLenToPosState";
                    if (!method.IsStatic && sig.Params.Count == 1 && RetIs("System.Void") && ParamIs(0, "System.UInt32"))
                        return "SetDictionarySize";
                    if (!method.IsStatic && sig.Params.Count == 2 && RetIs("System.Void") && ParamIs(0, "System.Int32") && ParamIs(1, "System.Int32"))
                        return "SetLiteralProperties";
                    if (!method.IsStatic && sig.Params.Count == 1 && RetIs("System.Void") && ParamIs(0, "System.Int32"))
                        return "SetPosBitsProperties";
                    break;
                case "State":
                    if (sig.Params.Count == 0 && RetIs("System.Boolean"))
                        return "IsMatchState";
                    if (sig.Params.Count == 0 && RetIs("System.Void"))
                    {
                        if (instrs.Any(i => i.IsLdcI4() && i.GetLdcI4Value() == 0))
                            return "Init";
                        var names = new[] { "Update", "UpdateWithLongRep", "UpdateWithShortRep", "UpdateWithMatchRep" };
                        var idx = stateUpdates++;
                        if (idx < names.Length)
                            return names[idx];
                    }
                    break;
            }
            return null;
        }

        private static string? SingleForwardName(MethodDef method)
        {
            if (!method.HasBody)
                return null;
            var instrs = method.Body.Instructions.Where(i => i.OpCode.Code != Code.Nop).ToList();
            var paramCount = method.Parameters.Count;
            if (instrs.Count != paramCount + 2)
                return null;
            if (instrs[instrs.Count - 1].OpCode.Code != Code.Ret)
                return null;
            var call = instrs[instrs.Count - 2];
            if (call.OpCode.Code is not (Code.Call or Code.Callvirt or Code.Newobj))
                return null;
            if (call.Operand is not IMethod target)
                return null;
            var tName = target.Name.ToString();
            if (tName.Length == 0 || Utils.IsInvalidName(tName))
                return null;
            if (tName.StartsWith("get_") && tName.Length > 4)
                tName = "Get" + tName.Substring(4);
            else if (tName.StartsWith("set_") && tName.Length > 4)
                tName = "Set" + tName.Substring(4);
            else if (tName.StartsWith("op_"))
                tName = tName.Substring(3);
            var tick = tName.IndexOf('`');
            if (tick > 0)
                tName = tName.Substring(0, tick);
            return tName.Length == 0 ? null : tName;
        }

        // ---------------- properties ----------------

        private void RenameProperties()
        {
            var count = 0;
            foreach (var prop in Type.Properties)
            {
                if (!Utils.IsInvalidName(prop.Name.ToString()))
                    continue;
                var original = prop.Name;
                string? newName = null;
                var getter = prop.GetMethod;
                if (getter != null && getter.HasBody)
                {
                    var instrs = getter.Body.Instructions.Where(i => i.OpCode.Code != Code.Nop).ToList();
                    if (newName == null && instrs.Count == 3 && instrs[1].Operand is MethodSpec gspec &&
                        gspec.Method.Name.ToString() == "GetComponent" &&
                        gspec.GenericInstMethodSig != null && gspec.GenericInstMethodSig.GenericArguments.Count == 1)
                    {
                        var compName = SimpleTypeName(gspec.GenericInstMethodSig.GenericArguments[0]);
                        if (compName != null && !Utils.IsInvalidName(compName))
                            newName = DedupMemberName(compName);
                    }
                    if (instrs.Count == 3 && instrs[1].OpCode.Code == Code.Ldfld &&
                        instrs[1].Operand is IField f && f.ResolveFieldDef() is { } fd &&
                        FieldNames.TryGetValue(fd.Name, out var fieldNewName))
                        newName = PascalCase(fieldNewName.TrimStart('_'));
                    // note: fd.Name is already the renamed field name at this point
                    if (newName == null && instrs.Count == 3 && instrs[1].OpCode.Code == Code.Ldfld &&
                        instrs[1].Operand is IField f2 && f2.ResolveFieldDef() is { } fd2)
                        newName = DedupMemberName(PascalCase(fd2.Name.ToString().TrimStart('_')));
                }
                newName ??= DedupMemberName("Prop" + count++);
                if (newName != null && !usedMemberNames.Contains(newName))
                    usedMemberNames.Add(newName);
                PropNames[original] = newName;
                prop.Name = newName;
            }
        }

        private void RenameGenericParameters()
        {
            if (Type.HasGenericParameters)
            {
                if (Type.GenericParameters.Count == 1)
                {
                    GenericParamNames[Type.GenericParameters[0].Name] = "T";
                    Type.GenericParameters[0].Name = "T";
                }
                else
                {
                    var count = 0;
                    foreach (var param in Type.GenericParameters)
                    {
                        GenericParamNames[param.Name] = "T" + count;
                        param.Name = "T" + count++;
                    }
                }
            }
        }

        // ---------------- LZMA shape classification ----------------

        private static bool IsStaticClass(TypeDef t) =>
            t.IsClass && t.Attributes.HasFlag(TypeAttributes.Abstract) && t.Attributes.HasFlag(TypeAttributes.Sealed);

        private static string? Classify(TypeDef t)
        {
            if (IsRangeDecoderShape(t)) return "RangeDecoder";
            if (IsBitTreeShape(t)) return "BitTreeDecoder";
            if (IsBitDecoderShape(t)) return "BitDecoder";
            if (IsDecoderMainShape(t)) return "Decoder";
            if (IsLenDecoderShape(t)) return "LenDecoder";
            if (IsLiteralDecoderShape(t)) return "LiteralDecoder";
            if (IsLiteralSubDecoderShape(t)) return "LiteralSubDecoder";
            if (IsOutWindowShape(t)) return "OutWindow";
            if (IsStateShape(t)) return "State";
            return null;
        }

        private static bool IsSingleUintStruct(TypeDef t) =>
            t.Fields.Count == 1 && t.Fields[0].FieldSig.Type.ElementType == ElementType.U4;

        private static bool IsBitDecoderShape(TypeDef t) =>
            t.IsValueType && IsSingleUintStruct(t) && t.Methods.Any(m => m.HasBody && m.MethodSig != null && m.MethodSig.Params.Count == 0 && m.Body.Instructions.Any(i => i.IsLdcI4() && i.GetLdcI4Value() == 1024));

        private static bool IsBitTreeShape(TypeDef t)
        {
            if (t.Fields.Count != 2) return false;
            var arrays = t.Fields.Where(f => f.FieldSig.Type.ElementType == ElementType.SZArray).ToList();
            var ints = t.Fields.Where(f => f.FieldSig.Type.ElementType == ElementType.I4).ToList();
            if (arrays.Count != 1 || ints.Count != 1) return false;
            var elem = arrays[0].FieldSig.Type.Next?.ToTypeDefOrRef()?.ResolveTypeDef();
            return elem != null && IsSingleUintStruct(elem);
        }

        private static bool IsRangeDecoderShape(TypeDef t)
        {
            if (t.Fields.Count != 3) return false;
            var types = t.Fields.Select(f => f.FieldSig.Type.FullName).OrderBy(x => x).ToArray();
            return types.SequenceEqual(new[] { "System.IO.Stream", "System.UInt32", "System.UInt32" });
        }

        private static bool IsDecoderMainShape(TypeDef t) =>
            t.Methods.Any(m => m.MethodSig != null && m.MethodSig.Params.Count == 4 &&
                m.MethodSig.Params[0].FullName == "System.IO.Stream" &&
                m.MethodSig.Params[1].FullName == "System.IO.Stream" &&
                m.MethodSig.Params[2].FullName == "System.Int64" &&
                m.MethodSig.Params[3].FullName == "System.Int64");

        private static bool IsLenDecoderShape(TypeDef t)
        {
            if (t.Fields.Count != 6) return false;
            var btArrays = t.Fields.Count(f => f.FieldSig.Type.ElementType == ElementType.SZArray && f.FieldSig.Type.Next?.ToTypeDefOrRef()?.ResolveTypeDef() is { } e && IsBitTreeShape(e));
            var singles = 0;
            var bitDecoders = 0;
            foreach (var f in t.Fields)
            {
                if (f.FieldSig.Type.ElementType == ElementType.SZArray) continue;
                var elem = f.FieldSig.Type.ToTypeDefOrRef()?.ResolveTypeDef();
                if (elem == null) continue;
                if (!f.IsStatic && IsBitTreeShape(elem)) singles++;
                if (IsSingleUintStruct(elem) && elem.IsValueType) bitDecoders++;
            }
            var uints = t.Fields.Count(f => f.FieldSig.Type.ElementType == ElementType.U4);
            return btArrays == 2 && singles == 1 && bitDecoders == 2 && uints == 1;
        }

        private static bool IsLiteralSubDecoderShape(TypeDef t)
        {
            if (t.Fields.Count != 1) return false;
            var f = t.Fields[0].FieldSig.Type;
            if (f.ElementType != ElementType.SZArray) return false;
            var elem = f.Next?.ToTypeDefOrRef()?.ResolveTypeDef();
            return elem != null && IsSingleUintStruct(elem);
        }

        private static bool IsLiteralDecoderShape(TypeDef t)
        {
            if (t.Fields.Count != 4) return false;
            var subArrays = t.Fields.Count(f => f.FieldSig.Type.ElementType == ElementType.SZArray && f.FieldSig.Type.Next?.ToTypeDefOrRef()?.ResolveTypeDef() is { } e && IsLiteralSubDecoderShape(e));
            var ints = t.Fields.Count(f => f.FieldSig.Type.ElementType == ElementType.I4);
            var uints = t.Fields.Count(f => f.FieldSig.Type.ElementType == ElementType.U4);
            return subArrays == 1 && ints == 2 && uints == 1;
        }

        private static bool IsStateShape(TypeDef t) =>
            t.IsValueType && IsSingleUintStruct(t) && t.Methods.Count(m => !m.Name.ToString().StartsWith(".")) >= 4;

        private static bool IsOutWindowShape(TypeDef t)
        {
            if (t.Fields.Count != 5) return false;
            var types = t.Fields.Select(f => f.FieldSig.Type.FullName).OrderBy(x => x).ToArray();
            return types.SequenceEqual(new[] { "System.IO.Stream", "System.UInt32", "System.UInt32", "System.UInt32", "System.UInt32[any]" }.Select(x => x.Replace("[any]", "[]")).OrderBy(x => x).ToArray())
                || (t.Fields.Count(f => f.FieldSig.Type.ElementType == ElementType.SZArray) == 1 &&
                    t.Fields.Count(f => f.FieldSig.Type.FullName == "System.IO.Stream") == 1 &&
                    t.Fields.Count(f => f.FieldSig.Type.ElementType == ElementType.U4) == 3);
        }

    }
}
