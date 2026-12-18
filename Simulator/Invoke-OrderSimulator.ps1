<#
.SYNOPSIS
    Phase 5 - Customer Order Simulator. Runs continuously on the simulator VM.

.DESCRIPTION
    Generates realistic customer order HTTP POST requests to the Springfield Box
    Factory orders API endpoint (/apps/orders/api/submit.aspx) hosted on the DC's
    IIS instance.

    Order wave lifecycle:
        1. Load IIS (WebBot) credentials from credentials.json
        2. Pick 1-4 random orders (customer, boxType, quantity, region)
        3. POST JSON payload to the orders API using Windows Auth (NTLM)
           via System.Net.WebClient with NetworkCredential
        4. Log each successful OrderId + order details to the daily log
        5. On a failed order (HTTP error, or a response without success=true and
           an orderId): log it as ERROR with the reason and continue
        6. After -MaxConsecutiveFailures failed orders in a row: exit 1

    Credentials are refreshed from credentials.json every 5 minutes so that
    any credential rotation by Blue Team is picked up automatically. If the
    file or its 'iis' entry cannot be read the script exits 1.

    No fallbacks: the IIS host is never discovered or guessed, and startup
    exits 1 if the host does not accept TCP connections on -Port.

.PARAMETER IisHost
    IP or FQDN of the IIS host. If blank, hosts.iis.ip from credentials.json
    is used. If neither is present the script exits 1.

.PARAMETER CredentialFile
    Path to credentials.json on the simulator VM.
    Default: C:\Simulator\credentials.json

.PARAMETER LogPath
    Directory for daily rotating log files.
    Default: C:\Simulator\Logs

.PARAMETER Port
    HTTP port for the IIS endpoint. Default: 80

.PARAMETER MaxConsecutiveFailures
    Number of consecutive failed order POSTs after which the script exits 1. Default 3.

.PARAMETER ConnectTimeoutMs
    Timeout for the startup TCP reachability check. Default 5000.

.NOTES
    Runs on the simulator VM (WORKGROUP - NOT domain-joined).
    Does NOT require -RunAsAdministrator.
    Requires network access to the IIS host on the specified port (default 80).

    Context: Educational / CTF / Active Directory Lab Environment
#>

param(
    [string]$IisHost        = "",
    [string]$CredentialFile = "C:\Simulator\credentials.json",
    [string]$LogPath        = "C:\Simulator\Logs",
    [int]$Port              = 80,
    [int]$MaxConsecutiveFailures = 3,
    [int]$ConnectTimeoutMs  = 5000
)

$ErrorActionPreference = "Stop"

# ==============================================================================
# LOGGING
# ==============================================================================

if (-not (Test-Path $LogPath)) { New-Item -ItemType Directory -Path $LogPath -Force | Out-Null }

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    # Rebuild log file path daily (rotation)
    $script:LogFile = Join-Path $LogPath "OrderSimulator_$(Get-Date -Format 'yyyyMMdd').log"
    $ts   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$ts] [$Level] $Message"
    switch ($Level) {
        "INFO"    { Write-Host $line -ForegroundColor Cyan    }
        "SUCCESS" { Write-Host $line -ForegroundColor Green   }
        "WARNING" { Write-Host $line -ForegroundColor Yellow  }
        "ERROR"   { Write-Host $line -ForegroundColor Red     }
        "STEP"    { Write-Host $line -ForegroundColor Magenta }
        default   { Write-Host $line }
    }
    $line | Out-File -FilePath $script:LogFile -Append -Encoding UTF8
}

# Initialise log file path at startup
$script:LogFile = Join-Path $LogPath "OrderSimulator_$(Get-Date -Format 'yyyyMMdd').log"

Write-Log "=================================================================" "INFO"
Write-Log "  BadderBlood Order Simulator" "INFO"
Write-Log "  Phase 5 - Springfield Box Factory Customer Orders" "INFO"
Write-Log "  Runs on Simulator VM (non-domain-joined)" "INFO"
Write-Log "=================================================================" "INFO"

# ==============================================================================
# THEMED CONTENT POOLS
# ==============================================================================

$Customers = @(
    "Acme Roadrunner Supplies",
    "Shelbyville Paper Co",
    "Globex Export LLC",
    "Brockway Industries",
    "Ogdenville Crafts",
    "Capital City Logistics",
    "North Haverbrook Packaging",
    "Cypress Creek Industries"
)

$BoxTypes = @(
    "Finisher Box",
    "Standard Corrugated",
    "Heavy Duty Double Wall",
    "Mailer Box",
    "The Mistake",
    "Economy Flat",
    "Telescoping Box"
)

$Regions = @(
    "Northeast",
    "Southeast",
    "Midwest",
    "Southwest",
    "West Coast",
    "International"
)

# ==============================================================================
# CREDENTIAL LOADING
# ==============================================================================

# credentials.json is required (written by Phase 1, Deploy-BlackTeamAccounts.ps1).
function Read-CredentialFile {
    if (-not (Test-Path -LiteralPath $CredentialFile -PathType Leaf)) {
        Write-Log "credentials.json not found at '$CredentialFile'. Run Phase 1 (Deploy-BlackTeamAccounts.ps1) on the DC and copy the Simulator folder to this VM, or pass -CredentialFile." "ERROR"
        exit 1
    }
    try {
        return (Get-Content -LiteralPath $CredentialFile -Raw -ErrorAction Stop | ConvertFrom-Json)
    } catch {
        Write-Log "Failed to read/parse '$CredentialFile' as JSON: $($_.Exception.Message)" "ERROR"
        exit 1
    }
}

function Import-IisCredential {
    <#
    .SYNOPSIS
        Loads the 'iis' entry (BlackTeam_WebBot) from credentials.json.
        Returns a hashtable with keys: Username, Password, Domain. Exits 1 on any problem.
    #>
    $entry = (Read-CredentialFile).iis
    if (-not $entry) {
        Write-Log "No 'iis' entry in $CredentialFile. Re-run Phase 1 (Deploy-BlackTeamAccounts.ps1)." "ERROR"
        exit 1
    }
    foreach ($field in 'username','domain','password') {
        if (-not $entry.$field) {
            Write-Log "credentials.json ('$CredentialFile') entry 'iis' has no '$field' value. Re-run Phase 1 (Deploy-BlackTeamAccounts.ps1)." "ERROR"
            exit 1
        }
    }
    return @{
        Username = $entry.username
        Password = $entry.password
        Domain   = $entry.domain
    }
}

# ==============================================================================
# IIS HOST (explicit -IisHost, else credentials.json hosts.iis.ip - nothing else)
# ==============================================================================

if (-not $IisHost) {
    $h = (Read-CredentialFile).hosts
    if (-not $h -or -not $h.iis -or -not $h.iis.ip) {
        Write-Log "No IIS host: -IisHost was not given and '$CredentialFile' has no hosts.iis.ip. Re-run Phase 1 (Deploy-BlackTeamAccounts.ps1) so credentials.json has a 'hosts' block, or pass -IisHost." "ERROR"
        exit 1
    }
    $IisHost = [string]$h.iis.ip
}
Write-Log "IIS host: $IisHost" "INFO"

# Startup reachability check - fail now rather than discovering it mid-loop.
$tcp = New-Object System.Net.Sockets.TcpClient
try {
    $ar = $tcp.BeginConnect($IisHost, $Port, $null, $null)
    if (-not $ar.AsyncWaitHandle.WaitOne($ConnectTimeoutMs)) { throw "no TCP connection within $ConnectTimeoutMs ms" }
    $tcp.EndConnect($ar)
} catch {
    Write-Log "Cannot reach IIS at ${IisHost}:$Port - $($_.Exception.Message). Check the address, that IIS is running (Phase 5, Deploy-OrderEndpoint.ps1), and the firewall between this VM and the host." "ERROR"
    exit 1
} finally {
    $tcp.Close()
}
Write-Log "Reachable: IIS at ${IisHost}:$Port" "SUCCESS"

# ==============================================================================
# ORDER POST FUNCTION
# ==============================================================================

function Send-Order {
    <#
    .SYNOPSIS
        POSTs a single order JSON payload to the orders API using WebClient + NTLM.
        Returns a result hashtable with keys: Success (bool), OrderId, StatusCode, Error.
    #>
    param(
        [string]$Url,
        [hashtable]$Cred,
        [string]$Customer,
        [string]$BoxType,
        [int]$Quantity,
        [string]$Region
    )

    $payload = [ordered]@{
        customer = $Customer
        boxType  = $BoxType
        quantity = $Quantity
        region   = $Region
    } | ConvertTo-Json -Compress

    $wc = New-Object System.Net.WebClient
    try {
        $wc.Headers.Add("Content-Type", "application/json")
        $wc.Credentials = New-Object System.Net.NetworkCredential(
            $Cred.Username,
            $Cred.Password,
            $Cred.Domain
        )

        $responseBytes = $wc.UploadData($Url, "POST", [System.Text.Encoding]::UTF8.GetBytes($payload))
        $responseText  = [System.Text.Encoding]::UTF8.GetString($responseBytes)
    } catch {
        # UploadData surfaces as MethodInvocationException wrapping the WebException.
        $ex = $_.Exception
        while ($ex -and -not ($ex -is [System.Net.WebException])) { $ex = $ex.InnerException }
        $statusCode = 0
        $detail = $_.Exception.Message
        if ($ex -and $ex.Response) {
            $statusCode = [int]$ex.Response.StatusCode
            $reader = New-Object System.IO.StreamReader($ex.Response.GetResponseStream())
            $detail = "$($ex.Message) Body: $($reader.ReadToEnd())"
            $reader.Dispose()
        }
        return @{ Success = $false; OrderId = $null; StatusCode = $statusCode; Error = $detail }
    } finally {
        $wc.Dispose()
    }

    # submit.aspx returns { "success": true, "orderId": N, ... } (Deploy-OrderEndpoint.ps1).
    # Anything else is a failed order, not a success with an unknown id.
    try {
        $respObj = $responseText | ConvertFrom-Json
    } catch {
        return @{ Success = $false; OrderId = $null; StatusCode = 200; Error = "HTTP 200 but the body is not JSON: $responseText" }
    }
    if ($respObj.success -ne $true -or -not $respObj.orderId) {
        return @{ Success = $false; OrderId = $null; StatusCode = 200; Error = "HTTP 200 but the API did not report success with an orderId: $responseText" }
    }
    return @{ Success = $true; OrderId = $respObj.orderId; StatusCode = 200; Error = $null }
}

# ==============================================================================
# MAIN LOOP
# ==============================================================================

$cred              = $null
$lastCredLoad      = [datetime]::MinValue
$credRefreshSec    = 300   # refresh credentials every 5 minutes

$consecutiveFails  = 0

$waveCount         = 0

# Endpoint URL (host fixed and validated at startup)
$baseUrl  = if ($Port -eq 80) { "http://$IisHost" } else { "http://${IisHost}:$Port" }
$orderUrl = "$baseUrl/apps/orders/api/submit.aspx"

Write-Log "Starting order simulation loop..." "INFO"
Write-Log "Credential file: $CredentialFile" "INFO"
Write-Log "Credential refresh interval: $credRefreshSec seconds" "INFO"

while ($true) {

    # ------------------------------------------------------------------
    # Refresh credentials every 5 minutes (or on first run).
    # Import-IisCredential exits 1 if the file or its 'iis' entry is unusable.
    # ------------------------------------------------------------------
    $secsSinceReload = ([datetime]::Now - $lastCredLoad).TotalSeconds
    if ($secsSinceReload -ge $credRefreshSec -or $null -eq $cred) {
        Write-Log "Loading credentials from $CredentialFile ..." "INFO"
        $cred         = Import-IisCredential
        $lastCredLoad = [datetime]::Now
        Write-Log "Credentials loaded: $($cred.Domain)\$($cred.Username)" "SUCCESS"
    }

    # ------------------------------------------------------------------
    # Determine wave size and inter-wave sleep
    # ------------------------------------------------------------------
    $waveCount++
    $orderCount = Get-Random -Minimum 1 -Maximum 5   # 1-4 orders
    $sleepSec   = Get-Random -Minimum 60 -Maximum 301  # 1-5 minute gap after wave

    Write-Log "--- Wave $waveCount | Sending $orderCount order(s) to $orderUrl ---" "STEP"

    $waveSuccess = 0
    $waveFail    = 0

    for ($i = 1; $i -le $orderCount; $i++) {
        $customer = $Customers | Get-Random
        $boxType  = $BoxTypes  | Get-Random
        $quantity = Get-Random -Minimum 10 -Maximum 501   # 10-500
        $region   = $Regions   | Get-Random

        Write-Log "Order $i/$orderCount - Customer: '$customer' | BoxType: '$boxType' | Qty: $quantity | Region: $region" "INFO"

        $result = Send-Order -Url      $orderUrl `
                             -Cred     $cred     `
                             -Customer $customer `
                             -BoxType  $boxType  `
                             -Quantity $quantity `
                             -Region   $region

        if ($result.Success) {
            Write-Log "Order accepted - OrderId: $($result.OrderId) | Customer: '$customer' | BoxType: '$boxType' | Qty: $quantity | Region: $region" "SUCCESS"
            $waveSuccess++
            $consecutiveFails = 0
        } else {
            $waveFail++
            $consecutiveFails++
            Write-Log "Order to $orderUrl FAILED (HTTP $($result.StatusCode)) as $($cred.Domain)\$($cred.Username) - $($result.Error) | Customer: '$customer' | BoxType: '$boxType' | Qty: $quantity (consecutive failures: $consecutiveFails/$MaxConsecutiveFailures)" "ERROR"

            if ($consecutiveFails -ge $MaxConsecutiveFailures) {
                Write-Log "$consecutiveFails consecutive order POSTs to $orderUrl failed - exiting. See the ERROR lines above; check the orders API (Phase 5, Deploy-OrderEndpoint.ps1) on $IisHost and the 'iis' account in $CredentialFile." "ERROR"
                exit 1
            }
        }

        # Brief gap between orders in the same wave (0.5-2 s)
        if ($i -lt $orderCount) {
            Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 2001)
        }
    }

    Write-Log "Wave $waveCount complete - Sent: $($waveSuccess + $waveFail) | Success: $waveSuccess | Failed: $waveFail" "INFO"
    Write-Log "Next wave in $sleepSec seconds." "INFO"

    Start-Sleep -Seconds $sleepSec
}
