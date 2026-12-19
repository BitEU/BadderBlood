# Runs INSIDE DC01 over SSH. Small read-only checks the host polls.
# Exit codes (the host's Wait-ForGuest relies on these):
#   0  = condition met (result on stdout)
#   1  = not ready yet (keep polling)
#   77 = definitive failure (host stops with the message)
param(
    [Parameter(Mandatory = $true)][ValidateSet('Domain', 'AnswerKey')][string]$Check,
    [string]$Expected
)

$ErrorActionPreference = 'Stop'

switch ($Check) {
    'Domain' {
        if (-not $Expected) { Write-Output "Guest-Probe -Check Domain requires -Expected <dns name>"; exit 77 }
        # AD Web Services can take minutes after boot; an error here means "not ready yet".
        try {
            Import-Module ActiveDirectory
            $d = Get-ADDomain
        } catch {
            Write-Output "Get-ADDomain not ready: $($_.Exception.Message)"
            exit 1
        }
        if ("$($d.DNSRoot)" -ne $Expected) {
            Write-Output "Get-ADDomain DNSRoot is '$($d.DNSRoot)', expected '$Expected'."
            exit 77
        }
        Write-Output "DNSRoot=$($d.DNSRoot) PDC=$($d.PDCEmulator)"
        exit 0
    }
    'AnswerKey' {
        # Invoke-BadderBlood writes C:\content\AnswerKey_yyyyMMdd_HHmmss (AnswerKey_Sections is source code).
        $keys = @(Get-ChildItem -LiteralPath 'C:\content' -Directory | Where-Object { $_.Name -match '^AnswerKey_\d{8}_\d{6}$' } | Sort-Object Name)
        if ($keys.Count -eq 0) {
            Write-Output "No C:\content\AnswerKey_<yyyyMMdd_HHmmss> folder exists - the answer key was not generated."
            exit 77
        }
        Write-Output $keys[-1].FullName
        exit 0
    }
}
