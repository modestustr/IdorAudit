// <copyright file="Program.cs" company="IdorAudit contributors">
// Copyright (c) IdorAudit contributors.
// </copyright>

namespace IdorAudit.Cli;

using System;
using System.IO;

/// <summary>
/// Runs the IdorAudit command-line application.
/// </summary>
internal static class Program
{
    /// <summary>
    /// Parses arguments, scans the requested directory, and writes the selected report.
    /// </summary>
    /// <param name="args">Command-line arguments.</param>
    /// <returns>The process exit code.</returns>
    internal static int Run(string[] args)
    {
        if (!CommandLineOptions.TryParse(args, out CommandLineOptions? options, out string? error))
        {
            Console.Error.WriteLine($"Error: {error}");
            Console.Error.WriteLine("Usage: IdorAudit.Cli --path <directory> [--format <markdown|json>] [--fail-on-findings]");
            return 2;
        }

        if (!Directory.Exists(options!.Path))
        {
            Console.Error.WriteLine($"Error: Directory does not exist: {options.Path}");
            return 2;
        }

        try
        {
            ScanReport report = new SourceScanner().Scan(options.Path);
            string output = options.Format switch
            {
                OutputFormat.Json => JsonReportFormatter.Format(report),
                _ => MarkdownReportFormatter.Format(report),
            };

            Console.Out.WriteLine(output);
            return options.FailOnFindings && report.Findings.Count > 0 ? 1 : 0;
        }
        catch (IOException exception)
        {
            Console.Error.WriteLine($"Error: Unable to read source files: {exception.Message}");
            return 2;
        }
        catch (UnauthorizedAccessException exception)
        {
            Console.Error.WriteLine($"Error: Access denied while reading source files: {exception.Message}");
            return 2;
        }
        catch (ArgumentException exception)
        {
            Console.Error.WriteLine($"Error: Invalid scan path: {exception.Message}");
            return 2;
        }
        catch (NotSupportedException exception)
        {
            Console.Error.WriteLine($"Error: Unsupported scan path: {exception.Message}");
            return 2;
        }
    }

    /// <summary>
    /// Provides the executable entry point.
    /// </summary>
    /// <param name="args">Command-line arguments.</param>
    /// <returns>The process exit code.</returns>
    private static int Main(string[] args)
    {
        return Run(args);
    }
}
