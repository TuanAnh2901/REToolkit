using System;
using System.IO;
using dnlib.DotNet;
using dnlib.DotNet.Writer;
using System.Collections.Generic;
using UnConfuserEx.Protections;
using log4net;
using log4net.Config;
using UnConfuserEx.Protections.Delegates;
using UnConfuserEx.Protections.AntiDebug;
using UnConfuserEx.Protections.AntiDump;
using UnConfuserEx.Protections.ProxyFix;

namespace UnConfuserEx
{
    internal class UnConfuserEx
    {
        static ILog Logger = LogManager.GetLogger("UnConfuserEx");

        static int Main(string[] args)
        {
            XmlConfigurator.Configure(typeof(UnConfuserEx).Assembly.GetManifestResourceStream("UnConfuserEx.log4net.xml"));

            string? outputArg = null;
            string? gamePath = null;
            var positional = new List<string>();
            for (var i = 0; i < args.Length; i++)
            {
                if (args[i] == "--game-path" && i + 1 < args.Length)
                {
                    gamePath = args[++i];
                }
                else if (args[i].StartsWith("--game-path="))
                {
                    gamePath = args[i].Substring("--game-path=".Length);
                }
                else if (args[i].StartsWith("--"))
                {
                    Logger.Error($"Unknown option: {args[i]}");
                    Logger.Error("Usage: unconfuser.exe <module path> [output path] [--game-path <game folder>]");
                    return 1;
                }
                else
                {
                    positional.Add(args[i]);
                }
            }

            if (positional.Count < 1 || positional.Count > 2)
            {
                Logger.Error("Usage: unconfuser.exe <module path> [output path] [--game-path <game folder>]");
                return 1;
            }
            outputArg = positional.Count == 2 ? positional[1] : null;

            var path = Path.GetFullPath(positional[0]);
            if (!File.Exists(path))
            {
                Logger.Error($"File {path} does not exist");
                return 1;
            }

            // Optional game assemblies: --game-path, or ask when interactive.
            // Answering no (or a bad path) runs exactly as before, bare.
            if (gamePath == null && GameAssemblies.ShouldPrompt())
                gamePath = GameAssemblies.PromptForGameFolder();

            List<string>? gameFolders = null;
            if (!string.IsNullOrWhiteSpace(gamePath))
            {
                gameFolders = GameAssemblies.NormalizeFolders(gamePath);
                if (gameFolders == null)
                    Logger.Warn($"Game folder not usable, continuing without assemblies: {gamePath}");
            }

            // Load the module (resolving external references against the
            // chosen game folder when one was given)
            ModuleContext context = gameFolders != null
                ? GameAssemblies.CreateContextWith(gameFolders)
                : new ModuleContext();
            ModuleDefMD module = ModuleDefMD.Load(path, context);

            if (gameFolders != null)
                GameAssemblies.ScanAndReport(module, gameFolders);

            var pipeline = new List<IProtection>
            {
                // If this is present, it MUST be removed first
                new AntiTamperRemover(),
                
                // This must then be removed second
                new ControlFlowRemover(),

                // And these can all be removed in any order
                new ResourcesRemover(),
                new ConstantsRemover(),
                new RefProxyRemover(),
                // Method-mode RefProxy proxies + static helper inlining/dead-code
                // removal, so the output needs no separate ProxyFixerCLI pass.
                new ProxyFixRemover(),
                new AntiDumpRemover(),
                new UnicodeRemover(),

                // Except for this, which requires constants to be removed
                new AntiDebugRemover(),
            };

            foreach (var p in pipeline)
            {
                if (p.IsPresent(ref module))
                {
                    Logger.Info($"{p.Name} detected, attempting to remove");
                    try
                    {
                        if (p.Remove(ref module))
                        {
                            Logger.Info($"Successfully removed {p.Name} protection");
                        }
                        else
                        {
                            Logger.Error($"Failed to remove {p.Name} protection");
                            return 1;
                        }
                    }
                    catch (Exception ex)
                    {
                        Logger.Fatal($"Caught exception when trying to remove {p.Name} protection");
                        Logger.Error(ex.ToString());
                        return 1;
                    }
                }
            }

            var newPath = $"{Path.GetDirectoryName(path)}\\{Path.GetFileNameWithoutExtension(path)}-deobfuscated{Path.GetExtension(path)}";
            if (outputArg != null)
            {
                // Use the user supplied path
                newPath = outputArg;
            }

            // Write the module back
            Logger.Info($"All detected protections removed. Writing new module to {newPath}");

            try
            {
                if (module.IsILOnly)
                {
                    ModuleWriterOptions writerOptions = new ModuleWriterOptions(module);
                    module.Write(newPath, writerOptions);
                }
                else
                {
                    NativeModuleWriterOptions writerOptions = new NativeModuleWriterOptions(module, true);
                    //writerOptions.Logger = DummyLogger.NoThrowInstance;
                    module.NativeWrite(newPath, writerOptions);
                }
            }
            catch (Exception ex)
            {
                Logger.Error("Failed to write module");
                Logger.Error(ex.ToString());
                return 1;
            }
            Logger.Info("Deobfuscated module successfully written");

            // Done
            return 0;
        }

    }
}