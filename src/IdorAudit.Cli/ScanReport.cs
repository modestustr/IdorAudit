// <copyright file="ScanReport.cs" company="IdorAudit contributors">
// Copyright (c) IdorAudit contributors.
// </copyright>

namespace IdorAudit.Cli;

using System.Collections.Generic;

/// <summary>
/// Contains the findings produced by a scan and their aggregate risk score.
/// </summary>
internal sealed class ScanReport
{
    /// <summary>
    /// Initializes a new instance of the <see cref="ScanReport"/> class.
    /// </summary>
    /// <param name="findings">The findings produced by the scan.</param>
    /// <param name="totalEndpointsScanned">The number of HTTP controller actions inspected.</param>
    internal ScanReport(IReadOnlyList<AuditFinding> findings, int totalEndpointsScanned)
    {
        this.Findings = findings;
        this.TotalEndpointsScanned = totalEndpointsScanned;
    }

    /// <summary>
    /// Gets the findings produced by the scan.
    /// </summary>
    internal IReadOnlyList<AuditFinding> Findings { get; }

    /// <summary>
    /// Gets the number of HTTP controller actions inspected.
    /// </summary>
    internal int TotalEndpointsScanned { get; }

    /// <summary>
    /// Gets the sum of all finding risk scores.
    /// </summary>
    internal int RiskScore
    {
        get
        {
            int total = 0;
            foreach (AuditFinding finding in this.Findings)
            {
                total += finding.RiskScore;
            }

            return total;
        }
    }
}
