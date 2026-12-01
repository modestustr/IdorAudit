# IdorAudit

IdorAudit is a standalone .NET 8 diagnostic CLI that scans C# source files for common insecure direct object reference risks and direct cryptography usage in ASP.NET Core controllers.

## Requirements

- .NET 8 SDK

## Build and test

```powershell
dotnet build IdorAudit.sln -c Release /p:TreatWarningsAsErrors=true
dotnet test IdorAudit.sln -c Release
```

## Usage

```powershell
dotnet tool install --global IdorAudit.Cli
idor-audit --path <directory>
```

The default report format is Markdown. Use `--format json` for machine-readable output. The `--fail-on-findings` option returns exit code `1` when any findings are present; invalid arguments or scan errors return exit code `2`.

## Rules

- **IDOR001** reports `HttpGet`, `HttpPost`, `HttpPut`, `HttpDelete`, and `HttpPatch` controller actions with identifier-like route tokens or parameters, including `id`, PascalCase `*Id`, and snake_case `*_id`, unless they are annotated with `[ProtectedId]` or `[AllowUnprotectedId]`.
- **IDOR002** reports direct `System.Security.Cryptography` usage in controller source files, including cryptography namespace imports, fully qualified calls, and object creation.

## Sample report

The following illustrative row shows the Markdown report format; it is not a benchmark result.

| File | Line | Controller | Action | HTTP verb | Parameter | Rule | Risk | Summary |
| --- | ---: | --- | --- | --- | --- | --- | ---: | --- |
| Controllers/OrdersController.cs | 18 | OrdersController | Get | GET | orderId | IDOR001 | 10 | An identifier-like action parameter or route token is not protected. |

## Remediation

IdorAudit findings are syntax-based candidates, not proof of an authorization vulnerability. Review each route's authorization policy and object-level ownership checks. Keep cryptographic operations behind a centralized security facade such as [SecurityHelperLibrary](https://github.com/modestustr/SecurityHelperLibrary), which can be added with `dotnet add package SecurityHelperLibrary`. For automated runtime and compile-time protection, see IdorGuard Pro.
