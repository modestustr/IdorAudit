// <copyright file="CommandLineOptions.cs" company="IdorAudit contributors">
// Copyright (c) IdorAudit contributors.
// </copyright>

namespace IdorAudit.Cli;

using System;

/// <summary>
/// Contains validated command-line options.
/// </summary>
internal sealed class CommandLineOptions
{
    /// <summary>
    /// Initializes a new instance of the <see cref="CommandLineOptions"/> class.
    /// </summary>
    /// <param name="path">The directory to scan.</param>
    /// <param name="format">The report format.</param>
    /// <param name="failOnFindings">Whether findings should cause a non-zero exit code.</param>
    internal CommandLineOptions(string path, OutputFormat format, bool failOnFindings)
    {
        this.Path = path;
        this.Format = format;
        this.FailOnFindings = failOnFindings;
    }

    /// <summary>
    /// Gets the directory to scan.
    /// </summary>
    internal string Path { get; }

    /// <summary>
    /// Gets the report format.
    /// </summary>
    internal OutputFormat Format { get; }

    /// <summary>
    /// Gets a value indicating whether findings should cause a non-zero exit code.
    /// </summary>
    internal bool FailOnFindings { get; }

    /// <summary>
    /// Parses the supported command-line arguments.
    /// </summary>
    /// <param name="args">The command-line arguments.</param>
    /// <param name="options">The parsed options, if valid.</param>
    /// <param name="error">The validation error, if parsing fails.</param>
    /// <returns><see langword="true"/> when parsing succeeds; otherwise, <see langword="false"/>.</returns>
    internal static bool TryParse(string[] args, out CommandLineOptions? options, out string? error)
    {
        string? path = null;
        OutputFormat format = OutputFormat.Markdown;
        bool formatSpecified = false;
        bool failOnFindings = false;

        for (int index = 0; index < args.Length; index++)
        {
            string argument = args[index];
            switch (argument)
            {
                case "--path":
                    if (path is not null)
                    {
                        options = null;
                        error = "The --path option can only be specified once.";
                        return false;
                    }

                    if (index + 1 >= args.Length || args[index + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        options = null;
                        error = "The --path option requires a directory.";
                        return false;
                    }

                    path = args[++index];
                    break;
                case "--format":
                    if (formatSpecified)
                    {
                        options = null;
                        error = "The --format option can only be specified once.";
                        return false;
                    }

                    if (index + 1 >= args.Length)
                    {
                        options = null;
                        error = "The --format option requires markdown or json.";
                        return false;
                    }

                    string formatArgument = args[++index];
                    if (string.Equals(formatArgument, "markdown", StringComparison.OrdinalIgnoreCase))
                    {
                        format = OutputFormat.Markdown;
                    }
                    else if (string.Equals(formatArgument, "json", StringComparison.OrdinalIgnoreCase))
                    {
                        format = OutputFormat.Json;
                    }
                    else
                    {
                        options = null;
                        error = "The --format value must be markdown or json.";
                        return false;
                    }

                    formatSpecified = true;
                    break;
                case "--fail-on-findings":
                    if (failOnFindings)
                    {
                        options = null;
                        error = "The --fail-on-findings option can only be specified once.";
                        return false;
                    }

                    failOnFindings = true;
                    break;
                default:
                    options = null;
                    error = $"Unknown argument: {argument}";
                    return false;
            }
        }

        if (string.IsNullOrWhiteSpace(path))
        {
            options = null;
            error = "The --path option is required.";
            return false;
        }

        options = new CommandLineOptions(path, format, failOnFindings);
        error = null;
        return true;
    }
}
