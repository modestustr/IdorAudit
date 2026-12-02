# IdorAudit

IdorAudit is an open-source .NET 8 command-line tool that uses Roslyn syntax analysis to flag review candidates in ASP.NET Core controller code. It is also a small, public project for gathering feedback on the usefulness and precision of these checks before separate commercial protection work is developed.

IdorAudit does not prove that a reported issue is exploitable, verify authorization behavior, or protect an application at runtime. A finding is a prompt for manual review; no finding is not proof that an application is secure.

## NuGet package status

The `IdorAudit.Cli` version `1.0.0` package is prepared, but is not currently published on NuGet.org. After publication, install and run the global tool with:

```powershell
dotnet tool install --global IdorAudit.Cli --version 1.0.0
idor-audit --path <directory>
```

Until then, run the CLI from a local checkout:

```powershell
dotnet run --project src/IdorAudit.Cli -c Release -- --path <directory>
```

The default report format is Markdown. Add `--format json` for machine-readable output, or `--fail-on-findings` to return exit code `1` when findings are present. Invalid arguments and scan errors return exit code `2`.

## What the scanner analyzes

IdorAudit recursively reads `.cs` files and excludes directories named `bin`, `obj`, and `.git`. Its current controller detection recognizes class declarations that directly name `ControllerBase` or `Controller` as a base type, or carry `[ApiController]`. It analyzes methods decorated with `[HttpGet]`, `[HttpPost]`, `[HttpPut]`, `[HttpDelete]`, or `[HttpPatch]`.

It does not currently analyze Minimal APIs, Razor Pages, FastEndpoints, custom indirect controller base classes, or routes that are not represented by these method attributes. The report's `TotalEndpointsScanned` value counts only the attributed methods found on controllers recognized by this scanner; it is not a count of every HTTP endpoint in the application.

## Rules

- **IDOR001** flags an identifier-like action parameter or literal route token named `id`, ending in PascalCase `Id` (such as `orderId`), or ending in `_id` (such as `order_id`) when the action or parameter does not have an attribute named `[ProtectedId]` or `[AllowUnprotectedId]`.

  This is a name-and-attribute syntax check. It does not inspect handler code, database queries, authorization policies, or ownership checks. The two attributes are treated as marker names only: IdorAudit does not verify that they exist, are implemented correctly, or enforce protection.

- **IDOR002** flags cryptography namespace `using` directives (including `using static`) in a source file containing a recognized controller, and fully qualified `System.Security.Cryptography` invocations or object creations inside a recognized controller.

  The import check is file-level and may report an import even when the cryptography API is not used by that controller. This syntax-only rule does not resolve type aliases or symbols, so indirect or aliased usage may not be detected.

## Understanding the report

Reports include source locations, controller/action details, rule codes, and a summary risk score. The score is a simple sum of 10 points per emitted finding; it is not a calibrated severity, exploitability, or likelihood rating.

Example format only; this is not a benchmark result:

| File | Line | Controller | Action | HTTP verb | Parameter | Rule | Risk | Summary |
| --- | ---: | --- | --- | --- | --- | --- | ---: | --- |
| Controllers/OrdersController.cs | 18 | OrdersController | Get | GET | orderId | IDOR001 | 10 | An identifier-like action parameter or route token is not protected. |

## Related projects and feedback

[SecurityHelperLibrary](https://github.com/modestustr/SecurityHelperLibrary) provides cryptographic building blocks, including HKDF and AES-GCM, that an application can use when implementing subject-bound resource tokens. Those primitives do not, by themselves, enforce per-object authorization; applications must still check that the authenticated user or tenant is allowed to access the requested resource. Add the package with:

```powershell
dotnet add package SecurityHelperLibrary
```

IdorGuard Pro is a planned, separate commercial product direction for automated runtime and compile-time protection. It is not implemented or distributed in this repository. IdorAudit's purpose here is limited to open-source diagnostics and collecting practical feedback.

Feedback is welcome, especially examples of supported controller patterns that produce false positives, missed patterns, or authorization approaches that a name-based scanner cannot assess.

## Build and test

```powershell
dotnet build IdorAudit.sln -c Release /p:TreatWarningsAsErrors=true
dotnet test IdorAudit.sln -c Release
```
