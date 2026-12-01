// <copyright file="ScanReport.cs" company="IdorAudit contributors">
// Copyright (c) IdorAudit contributors.
// </copyright>

namespace IdorAudit.Cli;

using System.Collections.Generic;
using System.Linq;

/// <summary>
/// Contains the findings produced by a scan and their aggregate risk score.
/// </summary>
internal sealed class ScanReport
{
    /// <summary>
    /// Initializes a new instance of the <see cref="ScanReport"/> class.
    /// </summary>
    /// <param name="findings">The findings produced by the scan.</param>
    internal ScanReport(IReadOnlyList<AuditFinding> findings)
    {
        this.Findings = findings;
    }

    /// <summary>
    /// Gets the findings produced by the scan.
    /// </summary>
    internal IReadOnlyList<AuditFinding> Findings { get; }

    /// <summary>
    /// Gets the sum of all finding risk scores.
    /// </summary>
    internal int RiskScore => this.Findings.Sum(finding => finding.RiskScore);
}
