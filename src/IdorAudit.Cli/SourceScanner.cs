// <copyright file="SourceScanner.cs" company="IdorAudit contributors">
// Copyright (c) IdorAudit contributors.
// </copyright>

namespace IdorAudit.Cli;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

/// <summary>
/// Scans C# source files for IDOR-related controller patterns.
/// </summary>
internal sealed class SourceScanner
{
    private const string CryptographyNamespace = "System.Security.Cryptography";

    private static readonly string[] HttpVerbAttributeNames =
    {
        "HttpGet",
        "HttpPut",
        "HttpDelete",
        "HttpPatch",
        "HttpPost",
    };

    private static readonly Regex RouteParameterRegex = new(
        @"\{(?<name>\*{0,2}[^}:?=]+)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly HashSet<string> ExcludedDirectoryNames = new(
        new[] { "bin", "obj", ".git" },
        StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Scans a directory tree and returns discovered diagnostics.
    /// </summary>
    /// <param name="rootPath">The root directory to scan.</param>
    /// <returns>The scan report.</returns>
    internal ScanReport Scan(string rootPath)
    {
        string fullRootPath = Path.GetFullPath(rootPath);
        List<AuditFinding> findings = new();
        int totalEndpointsScanned = 0;
        Stack<string> directories = new();
        directories.Push(fullRootPath);

        while (directories.Count > 0)
        {
            string currentDirectory = directories.Pop();
            foreach (string filePath in Directory.EnumerateFiles(currentDirectory, "*.cs", SearchOption.TopDirectoryOnly)
                         .OrderBy(path => path, StringComparer.OrdinalIgnoreCase))
            {
                totalEndpointsScanned += this.AnalyzeFile(fullRootPath, filePath, findings);
            }

            foreach (string childDirectory in Directory.EnumerateDirectories(currentDirectory, "*", SearchOption.TopDirectoryOnly)
                         .OrderByDescending(path => path, StringComparer.OrdinalIgnoreCase))
            {
                if (!ExcludedDirectoryNames.Contains(Path.GetFileName(childDirectory)))
                {
                    directories.Push(childDirectory);
                }
            }
        }

        return new ScanReport(findings, totalEndpointsScanned);
    }

    private static bool IsController(ClassDeclarationSyntax classDeclaration)
    {
        bool hasControllerBase = classDeclaration.BaseList?.Types.Any(
            baseType => GetRightmostName(baseType.Type) is "ControllerBase" or "Controller") == true;
        bool hasApiControllerAttribute = classDeclaration.AttributeLists
            .SelectMany(attributeList => attributeList.Attributes)
            .Any(attribute => GetAttributeName(attribute) == "ApiController");

        return hasControllerBase || hasApiControllerAttribute;
    }

    private static string GetRightmostName(TypeSyntax type)
    {
        return type switch
        {
            IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
            GenericNameSyntax generic => generic.Identifier.ValueText,
            QualifiedNameSyntax qualified => GetRightmostName(qualified.Right),
            AliasQualifiedNameSyntax aliasQualified => GetRightmostName(aliasQualified.Name),
            _ => type.ToString(),
        };
    }

    private static string GetAttributeName(AttributeSyntax attribute)
    {
        string name = attribute.Name switch
        {
            IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
            GenericNameSyntax generic => generic.Identifier.ValueText,
            QualifiedNameSyntax qualified => GetRightmostName(qualified),
            AliasQualifiedNameSyntax aliasQualified => GetRightmostName(aliasQualified),
            _ => attribute.Name.ToString(),
        };

        return name.EndsWith("Attribute", StringComparison.Ordinal)
            ? name[..^"Attribute".Length]
            : name;
    }

    private static bool IsIdLike(string name)
    {
        return string.Equals(name, "id", StringComparison.OrdinalIgnoreCase)
            || name.EndsWith("Id", StringComparison.Ordinal)
            || name.EndsWith("_id", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsCryptoUsing(UsingDirectiveSyntax usingDirective)
    {
        string namespaceName = usingDirective.Name?.ToString().Replace("global::", string.Empty, StringComparison.Ordinal)
            ?? string.Empty;
        return string.Equals(namespaceName, CryptographyNamespace, StringComparison.Ordinal)
            || namespaceName.StartsWith(CryptographyNamespace + ".", StringComparison.Ordinal);
    }

    private static bool IsFullyQualifiedCryptographyCall(InvocationExpressionSyntax invocation)
    {
        string invokedExpression = invocation.Expression.ToString()
            .Replace("global::", string.Empty, StringComparison.Ordinal);
        return invokedExpression.StartsWith(CryptographyNamespace + ".", StringComparison.Ordinal);
    }

    private static bool IsFullyQualifiedCryptographyCreation(ObjectCreationExpressionSyntax objectCreation)
    {
        string createdType = objectCreation.Type.ToString()
            .Replace("global::", string.Empty, StringComparison.Ordinal);
        return createdType.StartsWith(CryptographyNamespace + ".", StringComparison.Ordinal);
    }

    private static bool IsDirectCryptographyUse(SyntaxNode node)
    {
        if (node is InvocationExpressionSyntax invocation)
        {
            return IsFullyQualifiedCryptographyCall(invocation);
        }

        return node is ObjectCreationExpressionSyntax objectCreation
            && IsFullyQualifiedCryptographyCreation(objectCreation);
    }

    private static string GetHttpVerb(MethodDeclarationSyntax? method)
    {
        AttributeSyntax? verbAttribute = method?.AttributeLists
            .SelectMany(attributeList => attributeList.Attributes)
            .FirstOrDefault(attribute => HttpVerbAttributeNames.Contains(GetAttributeName(attribute), StringComparer.Ordinal));

        return verbAttribute is null
            ? "-"
            : GetAttributeName(verbAttribute)["Http".Length..].ToUpperInvariant();
    }

    private static int GetLineNumber(SyntaxNode node)
    {
        return node.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
    }

    private static IEnumerable<string> GetRouteParameterNames(string template)
    {
        foreach (Match match in RouteParameterRegex.Matches(template))
        {
            string parameterName = match.Groups["name"].Value.TrimStart('*');
            if (IsIdLike(parameterName))
            {
                yield return parameterName;
            }
        }
    }

    private static IEnumerable<string> GetRouteTemplates(
        IEnumerable<AttributeSyntax> attributes,
        bool includeHttpVerbAttributes)
    {
        foreach (AttributeSyntax attribute in attributes)
        {
            string attributeName = GetAttributeName(attribute);
            bool isRouteAttribute = string.Equals(attributeName, "Route", StringComparison.Ordinal);
            bool isHttpVerbAttribute = includeHttpVerbAttributes
                && HttpVerbAttributeNames.Contains(attributeName, StringComparer.Ordinal);

            if (!isRouteAttribute && !isHttpVerbAttribute)
            {
                continue;
            }

            foreach (AttributeArgumentSyntax argument in attribute.ArgumentList?.Arguments ?? default)
            {
                bool isTemplateArgument = argument.NameEquals is null
                    || string.Equals(argument.NameEquals.Name.Identifier.ValueText, "Template", StringComparison.Ordinal);

                if (isTemplateArgument && argument.Expression is LiteralExpressionSyntax literal
                    && literal.IsKind(SyntaxKind.StringLiteralExpression))
                {
                    yield return literal.Token.ValueText;
                }
            }
        }
    }

    private static bool HasProtectionAttribute(IEnumerable<AttributeSyntax> attributes)
    {
        return attributes.Any(attribute =>
        {
            string attributeName = GetAttributeName(attribute);
            return string.Equals(attributeName, "ProtectedId", StringComparison.Ordinal)
                || string.Equals(attributeName, "AllowUnprotectedId", StringComparison.Ordinal);
        });
    }

    private int AnalyzeFile(string rootPath, string filePath, ICollection<AuditFinding> findings)
    {
        string source = File.ReadAllText(filePath);
        SyntaxTree syntaxTree = CSharpSyntaxTree.ParseText(source, path: filePath);
        CompilationUnitSyntax root = syntaxTree.GetCompilationUnitRoot();
        ClassDeclarationSyntax[] controllers = root.DescendantNodes().OfType<ClassDeclarationSyntax>()
            .Where(IsController)
            .ToArray();

        if (controllers.Length == 0)
        {
            return 0;
        }

        int totalEndpointsScanned = 0;
        string relativePath = Path.GetRelativePath(rootPath, filePath)
            .Replace(Path.DirectorySeparatorChar, '/');

        foreach (UsingDirectiveSyntax usingDirective in root.DescendantNodes().OfType<UsingDirectiveSyntax>()
                     .Where(IsCryptoUsing))
        {
            foreach (ClassDeclarationSyntax controller in controllers)
            {
                findings.Add(new AuditFinding(
                    relativePath,
                    GetLineNumber(usingDirective),
                    controller.Identifier.ValueText,
                    "-",
                    "-",
                    "-",
                    "IDOR002",
                    10,
                    "Controller source imports System.Security.Cryptography directly."));
            }
        }

        foreach (ClassDeclarationSyntax controller in controllers)
        {
            foreach (SyntaxNode cryptoUse in controller.DescendantNodes()
                         .Where(IsDirectCryptographyUse))
            {
                MethodDeclarationSyntax? method = cryptoUse.FirstAncestorOrSelf<MethodDeclarationSyntax>();
                findings.Add(new AuditFinding(
                    relativePath,
                    GetLineNumber(cryptoUse),
                    controller.Identifier.ValueText,
                    method?.Identifier.ValueText ?? "-",
                    GetHttpVerb(method),
                    "-",
                    "IDOR002",
                    10,
                    "Controller code invokes System.Security.Cryptography directly."));
            }

            totalEndpointsScanned += this.AnalyzeController(relativePath, controller, findings);
        }

        return totalEndpointsScanned;
    }

    private int AnalyzeController(
        string relativePath,
        ClassDeclarationSyntax controller,
        ICollection<AuditFinding> findings)
    {
        int totalEndpointsScanned = 0;
        IEnumerable<AttributeSyntax> controllerAttributes = controller.AttributeLists
            .SelectMany(attributeList => attributeList.Attributes);

        foreach (MethodDeclarationSyntax method in controller.Members.OfType<MethodDeclarationSyntax>())
        {
            AttributeSyntax[] methodAttributes = method.AttributeLists
                .SelectMany(attributeList => attributeList.Attributes)
                .ToArray();
            AttributeSyntax[] verbAttributes = methodAttributes
                .Where(attribute => HttpVerbAttributeNames.Contains(GetAttributeName(attribute), StringComparer.Ordinal))
                .ToArray();

            if (verbAttributes.Length == 0 || HasProtectionAttribute(methodAttributes))
            {
                if (verbAttributes.Length > 0)
                {
                    totalEndpointsScanned++;
                }

                continue;
            }

            totalEndpointsScanned++;
            ParameterSyntax[] parameters = method.ParameterList.Parameters.ToArray();
            HashSet<string> matchingParameterNames = new(
                parameters.Select(parameter => parameter.Identifier.ValueText),
                StringComparer.OrdinalIgnoreCase);
            List<(string Name, SyntaxNode Location)> candidates = new();

            foreach (ParameterSyntax parameter in parameters)
            {
                string parameterName = parameter.Identifier.ValueText;
                if (IsIdLike(parameterName) && !HasProtectionAttribute(parameter.AttributeLists.SelectMany(list => list.Attributes)))
                {
                    candidates.Add((parameterName, parameter));
                }
            }

            IEnumerable<string> routeParameterNames = GetRouteTemplates(controllerAttributes, includeHttpVerbAttributes: false)
                .Concat(GetRouteTemplates(methodAttributes, includeHttpVerbAttributes: true))
                .SelectMany(GetRouteParameterNames)
                .Distinct(StringComparer.OrdinalIgnoreCase);

            foreach (string routeParameterName in routeParameterNames)
            {
                if (!matchingParameterNames.Contains(routeParameterName))
                {
                    candidates.Add((routeParameterName, method));
                }
            }

            foreach (AttributeSyntax verbAttribute in verbAttributes)
            {
                string httpVerb = GetAttributeName(verbAttribute)["Http".Length..].ToUpperInvariant();
                foreach ((string parameterName, SyntaxNode location) in candidates)
                {
                    findings.Add(new AuditFinding(
                        relativePath,
                        GetLineNumber(location),
                        controller.Identifier.ValueText,
                        method.Identifier.ValueText,
                        httpVerb,
                        parameterName,
                        "IDOR001",
                        10,
                        "An identifier-like action parameter or route token is not protected."));
                }
            }
        }

        return totalEndpointsScanned;
    }
}
