using dnlib.DotNet;
using log4net;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;

namespace UnConfuserEx
{
    /// <summary>
    /// Optional game-assemblies support: let the user point at their game
    /// folder (BepInEx interop/core, a MelonLoader Il2CppAssemblies folder,
    /// or a plain folder of reference dlls), scan the dlls + versions in
    /// it, and resolve the module's external references against it.
    /// Without a chosen folder everything runs exactly as before.
    /// </summary>
    internal static class GameAssemblies
    {
        private static readonly ILog Logger = LogManager.GetLogger("GameAssemblies");

        public static bool ShouldPrompt()
        {
            return !Console.IsInputRedirected ||
                Environment.GetEnvironmentVariable("UNCONFUSEREX_PROMPT") == "1";
        }

        public static string? PromptForGameFolder()
        {
            Console.Write("Use a game assemblies folder to resolve references (BepInEx interop/core)? [y/N] ");
            var answer = Console.ReadLine()?.Trim().ToLowerInvariant();
            if (answer != "y" && answer != "yes")
                return null;

            if (!Console.IsInputRedirected)
            {
                var picked = ShowFolderDialog();
                if (!string.IsNullOrWhiteSpace(picked))
                    return picked;
            }

            Console.Write("Paste game folder path (empty to skip): ");
            var path = Console.ReadLine()?.Trim().Trim('"');
            return string.IsNullOrWhiteSpace(path) ? null : path;
        }

        private static string? ShowFolderDialog()
        {
            string? result = null;
            var thread = new Thread(() =>
            {
                using var dlg = new FolderBrowserDialog
                {
                    Description = "Select the folder containing the game assemblies (BepInEx interop/core, or the game root folder)",
                    ShowNewFolderButton = false,
                };
                if (dlg.ShowDialog() == DialogResult.OK)
                    result = dlg.SelectedPath;
            });
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            thread.Join();
            return result;
        }

        /// <summary>
        /// Accepts a game root folder, an interop/core folder, or a flat
        /// folder of dlls. Returns the folders to search for assemblies,
        /// or null when the path is unusable.
        /// </summary>
        public static List<string>? NormalizeFolders(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return null;
            var p = path.Trim().Trim('"');
            if (!Directory.Exists(p))
                return null;

            string[] KnownSubPaths =
            {
                @"BepInEx\interop",
                @"BepInEx Game Files\BepInEx\interop",
                @"MelonLoader\Il2CppAssemblies",
                @"interop",
            };
            foreach (var sub in KnownSubPaths)
            {
                var candidate = Path.Combine(p, sub);
                if (Directory.Exists(candidate))
                    return WithSibling(candidate);
            }

            if (File.Exists(Path.Combine(p, "UnityEngine.CoreModule.dll")) ||
                File.Exists(Path.Combine(p, "Assembly-CSharp.dll")))
                return WithSibling(p);

            var leaf = new DirectoryInfo(p).Name;
            if (leaf == "interop" || leaf == "core")
                return WithSibling(p);

            // deep root: find UnityEngine.CoreModule.dll below it
            try
            {
                var found = Directory.EnumerateFiles(p, "UnityEngine.CoreModule.dll", SearchOption.AllDirectories).FirstOrDefault();
                if (found != null)
                    return WithSibling(Path.GetDirectoryName(found)!);
            }
            catch { }

            return new List<string> { p };
        }

        private static List<string> WithSibling(string folder)
        {
            var folders = new List<string> { folder };
            var leaf = new DirectoryInfo(folder).Name;
            var parent = Directory.GetParent(folder);
            if (parent == null)
                return folders;
            if (leaf == "interop")
            {
                var core = Path.Combine(parent.FullName, "core");
                if (Directory.Exists(core)) folders.Add(core);
            }
            else if (leaf == "core")
            {
                var interop = Path.Combine(parent.FullName, "interop");
                if (Directory.Exists(interop)) folders.Add(interop);
            }
            return folders;
        }

        public static ModuleContext CreateContextWith(IList<string> folders)
        {
            var resolver = new AssemblyResolver();
            foreach (var folder in folders)
                resolver.PreSearchPaths.Add(folder);
            return new ModuleContext(resolver);
        }

        public static void ScanAndReport(ModuleDefMD module, IList<string> folders)
        {
            var byName = new Dictionary<string, (Version Version, string Path)>(StringComparer.OrdinalIgnoreCase);
            var total = 0;
            foreach (var folder in folders)
            {
                if (!Directory.Exists(folder))
                    continue;
                foreach (var file in Directory.GetFiles(folder, "*.dll"))
                {
                    try
                    {
                        var an = AssemblyName.GetAssemblyName(file);
                        if (an.Name == null)
                            continue;
                        total++;
                        if (!byName.ContainsKey(an.Name))
                            byName[an.Name] = (an.Version ?? new Version(0, 0, 0, 0), file);
                    }
                    catch { /* native or unreadable dll: skip */ }
                }
            }

            Logger.Info($"Game assemblies: scanned {total} dlls in {folders.Count} folder(s)");
            var present = 0;
            var missing = 0;
            var versionMatches = 0;
            var versionMismatches = 0;
            foreach (var refer in module.GetAssemblyRefs())
            {
                var refName = refer.Name.ToString();
                // framework assemblies resolve from the runtime, not the game folder
                if (refName == "mscorlib" || refName == "netstandard" || refName.StartsWith("System."))
                    continue;
                if (byName.TryGetValue(refName, out var entry))
                {
                    present++;
                    var refVersion = refer.Version;
                    if (refVersion != null && refVersion != new Version(0, 0, 0, 0))
                    {
                        if (entry.Version == refVersion)
                        {
                            versionMatches++;
                            Logger.Info($"  {refName} {refVersion} -> present (version match)");
                        }
                        else
                        {
                            versionMismatches++;
                            Logger.Warn($"  {refName} {refVersion} -> present but version is {entry.Version}");
                        }
                    }
                    else
                    {
                        Logger.Info($"  {refName} -> present");
                    }
                }
                else
                {
                    missing++;
                    Logger.Warn($"  {refName} {refer.Version} -> MISSING in chosen folder(s)");
                }
            }
            Logger.Info($"Game assemblies: {present} present, {missing} missing, version matches={versionMatches} mismatches={versionMismatches}");
        }
    }
}
