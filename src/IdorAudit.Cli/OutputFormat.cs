// <copyright file="OutputFormat.cs" company="IdorAudit contributors">
// Copyright (c) IdorAudit contributors.
// </copyright>

namespace IdorAudit.Cli;

/// <summary>
/// Identifies a supported report format.
/// </summary>
internal enum OutputFormat
{
    /// <summary>
    /// Markdown output.
    /// </summary>
    Markdown,

    /// <summary>
    /// JSON output.
    /// </summary>
    Json,
}
