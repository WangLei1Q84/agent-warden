$ErrorActionPreference = 'Stop'

try {
    $payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
    Add-Type -AssemblyName System.Windows.Forms
    $result = [System.Windows.Forms.MessageBox]::Show(
        [string]$payload.message,
        'Agent Warden security confirmation',
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning,
        [System.Windows.Forms.MessageBoxDefaultButton]::Button2
    )
    if ($result -eq [System.Windows.Forms.DialogResult]::Yes) {
        [Console]::Out.Write('allow')
        exit 0
    }
    [Console]::Out.Write('deny')
    exit 2
} catch {
    [Console]::Error.Write('Agent Warden could not display the native approval dialog.')
    exit 1
}
