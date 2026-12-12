[CmdletBinding()]
param(
    [Parameter(Mandatory)][ipaddress]$IPv4,
    [Parameter(Mandatory)][ipaddress]$IPv6,
    [Parameter(Mandatory)][ipaddress]$DnsServer,
    [ValidateRange(1,65535)][int]$TcpPort = 443,
    [ValidateRange(5,600)][int]$Seconds = 45
)

$ErrorActionPreference = 'Stop'
if ($IPv4.AddressFamily -ne 'InterNetwork' -or $IPv6.AddressFamily -ne 'InterNetworkV6') {
    throw 'Provide separate IPv4 and IPv6 destinations on a test receiver you control.'
}

# A single A query for an intentionally invalid name. The DNS receiver should be under your control.
[byte[]]$query = 0x87,0x21,0x01,0,0,1,0,0,0,0,0,0, 0x05,0x67,0x75,0x61,0x72,0x64,
    0x07,0x69,0x6e,0x76,0x61,0x6c,0x69,0x64,0, 0,1,0,1
$finish = [DateTime]::UtcNow.AddSeconds($Seconds)
do {
    $clients = @()
    try {
        foreach ($target in @($IPv4,$IPv6)) {
            $socket = [Net.Sockets.TcpClient]::new($target.AddressFamily)
            $clients += [pscustomobject]@{ Endpoint = $target; Client = $socket; Attempt = $socket.ConnectAsync($target,$TcpPort) }
        }
        $udp = [Net.Sockets.UdpClient]::new($DnsServer.AddressFamily)
        try {
            $udp.Connect($DnsServer, 53)
            [void]$udp.Send($query,$query.Length)
        } catch { }
        finally { $udp.Dispose() }
        Start-Sleep -Milliseconds 100
        foreach ($client in $clients) {
            '{0:o} TCP {1} {2}' -f [DateTime]::UtcNow, $client.Endpoint, $client.Attempt.Status
        }
    } finally {
        foreach ($client in $clients) { $client.Client.Dispose() }
    }
} while ([DateTime]::UtcNow -lt $finish)
