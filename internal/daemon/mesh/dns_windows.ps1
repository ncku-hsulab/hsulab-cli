$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSHOME 'Modules\DnsClient\DnsClient.psd1')
$zone = '.hsulab.internal'
$server = '127.77.0.53'
$label = 'HsuLab Connect'
$owner = 'hsulabd.mesh.dns/1 {6ba78242-402b-4351-a618-c56b07ca01ae}'

function IsOwned($r) {
    return $r.DisplayName -ceq $label -and $r.Comment -ceq $owner -and
        ($r.Namespace -join ',') -eq $zone -and ($r.NameServers -join ',') -eq $server
}

function Overlaps($rules) {
    foreach ($r in $rules) {
        foreach ($ns in $r.Namespace) {
            $suffix = '.' + $ns.ToLowerInvariant().Trim([char[]]'*.')
            if ($suffix -eq '.' -or $suffix.EndsWith($zone) -or $zone.EndsWith($suffix)) {
                return $true
            }
        }
    }
    return $false
}

# Reclaim only our unchanged local rule, never a domain policy or another resolver.
foreach ($r in Get-DnsClientNrptRule) {
    if (IsOwned $r) {
        Remove-DnsClientNrptRule -Name $r.Name -Force
    }
}
if (!$install) { return }
if ((Overlaps (Get-DnsClientNrptRule)) -or (Overlaps (Get-DnsClientNrptPolicy -Effective))) {
    exit 23
}
Add-DnsClientNrptRule -Namespace $zone -NameServers $server -DisplayName $label -Comment $owner
# Group Policy can prevent a local rule from becoming effective.
for ($i = 0; $i -lt 20; $i++) {
    $rules = @(Get-DnsClientNrptPolicy -Effective | Where-Object { Overlaps @($_) })
    if ($rules.Count -eq 1 -and ($rules[0].Namespace -join ',') -eq $zone -and
        ($rules[0].NameServers -join ',') -eq $server) { return }
    Start-Sleep -Milliseconds 200
}
throw 'Connect DNS policy did not take effect'
