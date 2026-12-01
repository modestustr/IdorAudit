// <copyright file="MarkdownReportFormatter.cs" company="IdorAudit contributors">
// Copyright (c) IdorAudit contributors.
// </copyright>

namespace IdorAudit.Cli;

using System;
using System.Text;

/// <summary>
/// Formats scan reports as Markdown.
/// </summary>
internal static class MarkdownReportFormatter
{
    /// <summary>
    /// Formats a scan report as Markdown.
    /// </summary>
    /// <param name="report">The scan report.</param>
    /// <returns>The Markdown report.</returns>
    internal static string Format(ScanReport report)
    {
        StringBuilder output = new();
        output.AppendLine("# IdorAudit scan report");
        output.AppendLine();
        output.AppendLine($"- Findings: {report.Findings.Count}");
        output.AppendLine($"- Total endpoints scanned: {report.TotalEndpointsScanned}");
        output.AppendLine($"- Summary risk score: {report.RiskScore}");
        output.AppendLine();
        output.AppendLine("| File | Line | Controller | Action | HTTP verb | Parameter | Rule | Risk | Summary |");
        output.AppendLine("| --- | ---: | --- | --- | --- | --- | --- | ---: | --- |");

        foreach (AuditFinding finding in report.Findings)
        {
            output.Append("| ")
                .Append(EscapeTableCell(finding.FilePath)).Append(" | ")
                .Append(finding.LineNumber).Append(" | ")
                .Append(EscapeTableCell(finding.ControllerName)).Append(" | ")
                .Append(EscapeTableCell(finding.ActionName)).Append(" | ")
                .Append(EscapeTableCell(finding.HttpVerb)).Append(" | ")
                .Append(EscapeTableCell(finding.ParameterName)).Append(" | ")
                .Append(finding.RuleCode).Append(" | ")
                .Append(finding.RiskScore).Append(" | ")
                .Append(EscapeTableCell(finding.Summary)).AppendLine(" |");
        }

        output.AppendLine();
        output.Append("For automated runtime and compile-time protection, see the IdorGuard.Pro package.");
        return output.ToString();
    }

    private static string EscapeTableCell(string value)
    {
        return value.Replace("|", "\\|", StringComparison.Ordinal)
            .Replace("\r", " ", StringComparison.Ordinal)
            .Replace("\n", " ", StringComparison.Ordinal);
    }
}
