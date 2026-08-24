$ErrorActionPreference = 'Stop'

try {
    $source = [Console]::In.ReadToEnd()
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput(
        $source,
        [ref]$tokens,
        [ref]$parseErrors
    )

    $commands = @(
        $ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.CommandAst]
        }, $true) | ForEach-Object {
            $elements = @($_.CommandElements | ForEach-Object { $_.Extent.Text })
            $name = $_.GetCommandName()
            [pscustomobject]@{
                name = $name
                elements = $elements
                raw = $_.Extent.Text
                dynamic = [string]::IsNullOrWhiteSpace($name)
            }
        }
    )

    $errors = @(
        $parseErrors | ForEach-Object {
            [pscustomobject]@{
                message = $_.Message
                start = $_.Extent.StartOffset
                end = $_.Extent.EndOffset
            }
        }
    )

    [Console]::Out.Write((@{
        commands = $commands
        errors = $errors
    } | ConvertTo-Json -Depth 6 -Compress))
    exit 0
} catch {
    [Console]::Error.Write('PowerShell parser failed without executing the inspected command.')
    exit 1
}
