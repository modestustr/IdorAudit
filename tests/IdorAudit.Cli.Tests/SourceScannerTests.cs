// <copyright file="SourceScannerTests.cs" company="IdorAudit contributors">
// Copyright (c) IdorAudit contributors.
// </copyright>

namespace IdorAudit.Cli.Tests;

using System;
using System.IO;
using System.Text.Json;
using IdorAudit.Cli;
using Xunit;

/// <summary>
/// Verifies controller scanning and report behavior.
/// </summary>
public sealed class SourceScannerTests
{
    /// <summary>
    /// Reports an unprotected identifier parameter on an HTTP action.
    /// </summary>
    [Fact]
    public void Scan_ReportsUnprotectedIdentifierParameter()
    {
        using TemporaryDirectory directory = new();
        const string source = """
            using Microsoft.AspNetCore.Mvc;

            [ApiController]
            public sealed class OrdersController : ControllerBase
            {
                [HttpGet]
                public IActionResult Get(int orderId) => Ok();
            }
            """;
        directory.WriteFile("OrdersController.cs", source);

        ScanReport report = new SourceScanner().Scan(directory.Path);

        AuditFinding finding = Assert.Single(report.Findings);
        Assert.Equal("IDOR001", finding.RuleCode);
        Assert.Equal("OrdersController", finding.ControllerName);
        Assert.Equal("Get", finding.ActionName);
        Assert.Equal("GET", finding.HttpVerb);
        Assert.Equal("orderId", finding.ParameterName);
        Assert.Equal(10, report.RiskScore);
    }

    /// <summary>
    /// Does not report parameters protected or explicitly allowed by an attribute.
    /// </summary>
    /// <param name="attributeName">The protection attribute applied to the action parameter.</param>
    [Theory]
    [InlineData("ProtectedId")]
    [InlineData("AllowUnprotectedId")]
    public void Scan_SkipsParametersWithProtectionAttributes(string attributeName)
    {
        using TemporaryDirectory directory = new();
        string source = $$"""
            using Microsoft.AspNetCore.Mvc;

            [ApiController]
            public sealed class ProtectedController : ControllerBase
            {
                [HttpGet]
                public IActionResult Get([{{attributeName}}("Order")] int id) => Ok();
            }
            """;
        directory.WriteFile("ProtectedController.cs", source);

        ScanReport report = new SourceScanner().Scan(directory.Path);

        Assert.Empty(report.Findings);
    }

    /// <summary>
    /// Reports identifier route placeholders even when the action has no matching parameter.
    /// </summary>
    /// <param name="routeTemplate">The HTTP route template containing an identifier constraint.</param>
    /// <param name="parameterName">The expected identifier token.</param>
    [Theory]
    [InlineData("{id:int}", "id")]
    [InlineData("{invoiceId:guid}", "invoiceId")]
    public void Scan_ReportsIdentifierInRouteTemplate(string routeTemplate, string parameterName)
    {
        using TemporaryDirectory directory = new();
        string source = $$"""
            using Microsoft.AspNetCore.Mvc;

            [ApiController]
            [Route("api/products")]
            public sealed class ProductsController : ControllerBase
            {
                [HttpPatch("{{routeTemplate}}")]
                public IActionResult Update() => NoContent();
            }
            """;
        directory.WriteFile("ProductsController.cs", source);

        ScanReport report = new SourceScanner().Scan(directory.Path);

        AuditFinding finding = Assert.Single(report.Findings);
        Assert.Equal(parameterName, finding.ParameterName);
        Assert.Equal("PATCH", finding.HttpVerb);
        Assert.Equal("IDOR001", finding.RuleCode);
    }

    /// <summary>
    /// Reports direct cryptography imports only in controller source files.
    /// </summary>
    [Fact]
    public void Scan_ReportsCryptographyUsingInControllerFile()
    {
        using TemporaryDirectory directory = new();
        const string controllerSource = """
            using System.Security.Cryptography;
            using Microsoft.AspNetCore.Mvc;

            [ApiController]
            public sealed class SecureController : ControllerBase
            {
                [HttpGet]
                public IActionResult Get() => Ok();
            }
            """;
        const string nonControllerSource = """
            using Microsoft.AspNetCore.Mvc;

            public sealed class NotAController
            {
                [HttpGet]
                public IActionResult Get(int id) => throw new System.NotImplementedException();
            }
            """;
        directory.WriteFile("SecureController.cs", controllerSource);
        directory.WriteFile("CryptoUtility.cs", "using System.Security.Cryptography;");
        directory.WriteFile("NotAController.cs", nonControllerSource);

        ScanReport report = new SourceScanner().Scan(directory.Path);

        AuditFinding finding = Assert.Single(report.Findings);
        Assert.Equal("IDOR002", finding.RuleCode);
        Assert.Equal("SecureController", finding.ControllerName);
        Assert.Equal("-", finding.ActionName);
        Assert.Equal("SecureController.cs", finding.FilePath);
    }

    /// <summary>
    /// Reports fully qualified cryptography calls in controller actions without a using directive.
    /// </summary>
    [Fact]
    public void Scan_ReportsFullyQualifiedCryptographyCall()
    {
        using TemporaryDirectory directory = new();
        const string source = """
            using Microsoft.AspNetCore.Mvc;

            [ApiController]
            public sealed class SecureController : ControllerBase
            {
                [HttpGet]
                public IActionResult Get()
                {
                    System.Security.Cryptography.Aes.Create();
                    return Ok();
                }
            }
            """;
        directory.WriteFile("SecureController.cs", source);

        ScanReport report = new SourceScanner().Scan(directory.Path);

        AuditFinding finding = Assert.Single(report.Findings);
        Assert.Equal("IDOR002", finding.RuleCode);
        Assert.Equal("SecureController", finding.ControllerName);
        Assert.Equal("Get", finding.ActionName);
        Assert.Equal("GET", finding.HttpVerb);
    }

    /// <summary>
    /// Does not report body DTO parameters or parameterless collection actions as identifier risks.
    /// </summary>
    [Fact]
    public void Scan_DoesNotReportBodyDtoOrParameterlessCollectionAction()
    {
        using TemporaryDirectory directory = new();
        const string source = """
            using Microsoft.AspNetCore.Mvc;

            public sealed class CreateInvoiceRequest
            {
                public string Description { get; set; } = string.Empty;
            }

            [ApiController]
            public sealed class InvoicesController : ControllerBase
            {
                [HttpPost]
                public IActionResult Create([FromBody] CreateInvoiceRequest dto) => Ok();

                [HttpGet]
                public IActionResult GetAll() => Ok();
            }
            """;
        directory.WriteFile("InvoicesController.cs", source);

        ScanReport report = new SourceScanner().Scan(directory.Path);

        Assert.Empty(report.Findings);
    }

    /// <summary>
    /// Excludes generated and version-control directories from recursive scanning.
    /// </summary>
    [Fact]
    public void Scan_ExcludesBinObjAndGitDirectories()
    {
        using TemporaryDirectory directory = new();
        const string vulnerableController = """
            using Microsoft.AspNetCore.Mvc;

            [ApiController]
            public sealed class HiddenController : ControllerBase
            {
                [HttpGet]
                public IActionResult Get(int id) => Ok();
            }
            """;
        directory.WriteFile(Path.Combine("bin", "Hidden.cs"), vulnerableController);
        directory.WriteFile(Path.Combine("obj", "Hidden.cs"), vulnerableController);
        directory.WriteFile(Path.Combine(".git", "Hidden.cs"), vulnerableController);

        ScanReport report = new SourceScanner().Scan(directory.Path);

        Assert.Empty(report.Findings);
    }

    /// <summary>
    /// Includes machine-readable fields and the commercial protection footer in JSON output.
    /// </summary>
    [Fact]
    public void JsonReport_ContainsFindingFieldsAndFooter()
    {
        AuditFinding finding = new(
            "Controllers/OrdersController.cs",
            12,
            "OrdersController",
            "Get",
            "GET",
            "id",
            "IDOR001",
            10,
            "Unprotected identifier.");
        ScanReport report = new(new[] { finding });

        using JsonDocument document = JsonDocument.Parse(JsonReportFormatter.Format(report));

        JsonElement root = document.RootElement;
        Assert.Equal(1, root.GetProperty("findingCount").GetInt32());
        Assert.Equal(10, root.GetProperty("riskScore").GetInt32());
        Assert.Equal("Controllers/OrdersController.cs", root.GetProperty("findings")[0].GetProperty("filePath").GetString());
        Assert.Contains("IdorGuard.Pro", root.GetProperty("footer").GetString(), StringComparison.Ordinal);

        string markdown = MarkdownReportFormatter.Format(report);
        Assert.Contains("Summary risk score: 10", markdown, StringComparison.Ordinal);
        Assert.EndsWith("IdorGuard.Pro package.", markdown, StringComparison.Ordinal);
    }

    /// <summary>
    /// Returns exit code one and emits JSON when findings are present and fail-on-findings is enabled.
    /// </summary>
    [Fact]
    public void Run_FailOnFindingsReturnsOne()
    {
        using TemporaryDirectory directory = new();
        const string source = """
            using Microsoft.AspNetCore.Mvc;

            [ApiController]
            public sealed class OrdersController : ControllerBase
            {
                [HttpGet]
                public IActionResult Get(int id) => Ok();
            }
            """;
        directory.WriteFile("OrdersController.cs", source);

        TextWriter originalOutput = Console.Out;
        using StringWriter capturedOutput = new();
        try
        {
            Console.SetOut(capturedOutput);
            int exitCode = Program.Run(new[]
            {
                "--path",
                directory.Path,
                "--format",
                "json",
                "--fail-on-findings",
            });

            Assert.Equal(1, exitCode);
            using JsonDocument document = JsonDocument.Parse(capturedOutput.ToString());
            Assert.Equal(1, document.RootElement.GetProperty("findingCount").GetInt32());
        }
        finally
        {
            Console.SetOut(originalOutput);
        }
    }

    /// <summary>
    /// Parses the default format and optional fail-on-findings flag.
    /// </summary>
    [Fact]
    public void CommandLineOptions_UsesMarkdownByDefault()
    {
        bool parsed = CommandLineOptions.TryParse(
            new[] { "--path", "src", "--fail-on-findings" },
            out CommandLineOptions? options,
            out string? error);

        Assert.True(parsed, error);
        Assert.NotNull(options);
        Assert.Equal(OutputFormat.Markdown, options.Format);
        Assert.True(options.FailOnFindings);
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="TemporaryDirectory"/> class.
        /// </summary>
        public TemporaryDirectory()
        {
            this.Path = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                "IdorAudit.Tests",
                Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(this.Path);
        }

        /// <summary>
        /// Gets the temporary directory path.
        /// </summary>
        public string Path { get; }

        /// <summary>
        /// Writes a source file under the temporary directory.
        /// </summary>
        /// <param name="relativePath">The source path relative to the temporary directory.</param>
        /// <param name="content">The file contents.</param>
        public void WriteFile(string relativePath, string content)
        {
            string fullPath = System.IO.Path.Combine(this.Path, relativePath);
            string? parentPath = System.IO.Path.GetDirectoryName(fullPath);
            if (parentPath is not null)
            {
                Directory.CreateDirectory(parentPath);
            }

            File.WriteAllText(fullPath, content);
        }

        /// <summary>
        /// Removes this test's temporary directory.
        /// </summary>
        public void Dispose()
        {
            Directory.Delete(this.Path, recursive: true);
        }
    }
}
