# IdorAudit

IdorAudit is a standalone .NET 8 diagnostic CLI that scans C# source files for common insecure direct object reference risks in ASP.NET Core controllers.

## Requirements

- .NET 8 SDK

## Build and test

```powershell
dotnet build IdorAudit.sln -c Release
dotnet test IdorAudit.sln -c Release
```

## Usage

```powershell
dotnet tool install --global IdorAudit.Cli
idor-audit --path <directory>
dotnet run --project src/IdorAudit.Cli -- --path <directory>
dotnet run --project src/IdorAudit.Cli -- --path <directory> --format json
dotnet run --project src/IdorAudit.Cli -- --path <directory> --fail-on-findings
```

The default report format is Markdown. Use `--format json` for machine-readable output. The `--fail-on-findings` option returns exit code `1` when any findings are present; invalid arguments or scan errors return exit code `2`.

## Rules

- **IDOR001** reports `HttpGet`, `HttpPut`, `HttpDelete`, and `HttpPatch` controller actions with identifier-like route tokens or parameters unless they are annotated with `[ProtectedId]` or `[AllowUnprotectedId]`.
- **IDOR002** reports a direct `using System.Security.Cryptography;` directive in an ASP.NET Core controller source file.

Scanning is syntax-based and does not replace a security review or runtime testing. Findings include source locations and a summary risk score. For automated runtime and compile-time protection, see IdorGuard Pro.
