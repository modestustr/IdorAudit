// <copyright file="AuditFinding.cs" company="IdorAudit contributors">
// Copyright (c) IdorAudit contributors.
// </copyright>

namespace IdorAudit.Cli;

/// <summary>
/// Describes a diagnostic discovered in scanned source code.
/// </summary>
internal sealed class AuditFinding
{
    /// <summary>
    /// Initializes a new instance of the <see cref="AuditFinding"/> class.
    /// </summary>
    /// <param name="filePath">The source path relative to the scan root.</param>
    /// <param name="lineNumber">The one-based source line number.</param>
    /// <param name="controllerName">The controller type name.</param>
    /// <param name="actionName">The action method name.</param>
    /// <param name="httpVerb">The HTTP verb associated with the action.</param>
    /// <param name="parameterName">The affected parameter or route token.</param>
    /// <param name="ruleCode">The diagnostic rule code.</param>
    /// <param name="riskScore">The risk score assigned to the finding.</param>
    /// <param name="summary">A concise description of the finding.</param>
    internal AuditFinding(
        string filePath,
        int lineNumber,
        string controllerName,
        string actionName,
        string httpVerb,
        string parameterName,
        string ruleCode,
        int riskScore,
        string summary)
    {
        this.FilePath = filePath;
        this.LineNumber = lineNumber;
        this.ControllerName = controllerName;
        this.ActionName = actionName;
        this.HttpVerb = httpVerb;
        this.ParameterName = parameterName;
        this.RuleCode = ruleCode;
        this.RiskScore = riskScore;
        this.Summary = summary;
    }

    /// <summary>
    /// Gets the source path relative to the scan root.
    /// </summary>
    internal string FilePath { get; }

    /// <summary>
    /// Gets the one-based source line number.
    /// </summary>
    internal int LineNumber { get; }

    /// <summary>
    /// Gets the controller type name.
    /// </summary>
    internal string ControllerName { get; }

    /// <summary>
    /// Gets the action method name.
    /// </summary>
    internal string ActionName { get; }

    /// <summary>
    /// Gets the HTTP verb associated with the action.
    /// </summary>
    internal string HttpVerb { get; }

    /// <summary>
    /// Gets the affected parameter or route token.
    /// </summary>
    internal string ParameterName { get; }

    /// <summary>
    /// Gets the diagnostic rule code.
    /// </summary>
    internal string RuleCode { get; }

    /// <summary>
    /// Gets the risk score assigned to the finding.
    /// </summary>
    internal int RiskScore { get; }

    /// <summary>
    /// Gets the concise description of the finding.
    /// </summary>
    internal string Summary { get; }
}
