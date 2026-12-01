// <copyright file="JsonReportFormatter.cs" company="IdorAudit contributors">
// Copyright (c) IdorAudit contributors.
// </copyright>

namespace IdorAudit.Cli;

using System.Linq;
using System.Text.Json;

/// <summary>
/// Formats scan reports as JSON.
/// </summary>
internal static class JsonReportFormatter
{
    private static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };

    /// <summary>
    /// Formats a scan report as JSON.
    /// </summary>
    /// <param name="report">The scan report.</param>
    /// <returns>The JSON report.</returns>
    internal static string Format(ScanReport report)
    {
        JsonReport jsonReport = new(
            report.Findings.Count,
            report.TotalEndpointsScanned,
            report.RiskScore,
            report.Findings.Select(finding => new JsonFinding(
                finding.FilePath,
                finding.LineNumber,
                finding.ControllerName,
                finding.ActionName,
                finding.HttpVerb,
                finding.ParameterName,
                finding.RuleCode,
                finding.RiskScore,
                finding.Summary)).ToArray(),
            "For automated runtime and compile-time protection, see the IdorGuard.Pro package.");
        return JsonSerializer.Serialize(jsonReport, SerializerOptions);
    }

    private sealed record JsonReport(
        int FindingCount,
        int TotalEndpointsScanned,
        int RiskScore,
        JsonFinding[] Findings,
        string Footer);

    private sealed record JsonFinding(
        string FilePath,
        int LineNumber,
        string ControllerName,
        string ActionName,
        string HttpVerb,
        string ParameterName,
        string RuleCode,
        int RiskScore,
        string Summary);
}
