package CCLicenses::Hardware;

# CC-HWID: identifies this computer by several independent parts instead of a single value.
#
# Each part is hashed together with the application name, so serial numbers never leave the computer.
# The server recognises the computer while most of its parts are the same: a new disk, more memory or a
# reinstalled system do not need a reset. Nothing is stored on the computer, so there is nothing to
# delete to look like a new one. It does not need administrator rights.

use strict;
use warnings;

use Digest::SHA qw(sha256_hex);
use Encode qw(encode);
use MIME::Base64 qw(encode_base64);
use Sys::Hostname qw(hostname);

# code => how many values are kept. The codes and these limits are fixed by the server.
my %LIMITS = (sm => 1, bb => 1, dk => 3, rm => 4, cp => 1, gp => 2, mc => 3, os => 1);

# Many boards leave texts such as "Default string": they would be equal on thousands of computers.
my $PLACEHOLDERS = qr/\A(?:TOBEFILLED.*|DEFAULTSTRING|SYSTEMSERIALNUMBER|(?:BASE|MOTHER)?BOARDSERIAL.*|SERIALNUMBER|NONE|NOTSPECIFIED|NOTAPPLICABLE|NOTAVAILABLE|NOTPROVIDED|UNKNOWN|INVALID|EMPTY|OEM|0?123456789.*|03000200040005000006000700080009)\z/;
my $VIRTUAL_MAKERS = qr/\A(?:005056|000C29|000569|080027|00155D|001C42)/;

sub id {
    my ($app_name) = @_;
    my %found;
    for my $part ($^O eq 'MSWin32' ? _windows() : $^O eq 'darwin' ? _mac() : _linux()) {
        my ($code, $value) = @$part;
        $value = uc join ' ', split ' ', $value // '';
        next if !$LIMITS{$code} || !_is_real($value) || ($code eq 'mc' && !_is_physical_card($value));
        $found{$code}{$code . substr sha256_hex("cchwid1\n$app_name\n$code\n$value"), 0, 20} = 1;
    }
    my @id = ('cch1');
    for my $code (sort keys %found) {
        my @values = sort keys %{$found{$code}};
        push @id, grep { defined } @values[0 .. $LIMITS{$code} - 1];
    }
    return join '.', @id;
}

sub _is_real {
    my ($value) = @_;
    (my $serial = $value) =~ s/.*\|//s;
    $serial =~ s/[^A-Z0-9]//g;
    return length $serial >= 4 && $serial !~ /\A(.)\1*\z/ && $serial !~ $PLACEHOLDERS;
}

# Random addresses (second bit of the first byte) and virtual machine adapters change too often.
sub _is_physical_card { my ($mac) = @_; return $mac =~ /\A[0-9A-F]{12}\z/ && !(hex(substr $mac, 0, 2) & 3) && $mac !~ $VIRTUAL_MAKERS }

sub _windows {

    # Windows answers through CIM.
    my $script = <<'PS';
$ErrorActionPreference = 'SilentlyContinue'
Get-CimInstance Win32_ComputerSystemProduct | % { 'sm=' + $_.UUID.Replace('-', '') }
Get-CimInstance Win32_BaseBoard | % { 'bb=' + $_.Product + '|' + $_.SerialNumber }
Get-CimInstance Win32_Processor | select -First 1 | % { 'cp=' + $_.ProcessorId + '|' + $_.Name }
Get-CimInstance Win32_PhysicalMemory | % { 'rm=' + $_.PartNumber + '|' + $_.SerialNumber }
Get-CimInstance Win32_DiskDrive | ? { $_.InterfaceType -ne 'USB' -and $_.PNPDeviceID -notlike 'USB*' } | % { 'dk=' + $_.SerialNumber }
Get-CimInstance Win32_VideoController | ? PNPDeviceID -like 'PCI*' | % { 'gp=' + $_.PNPDeviceID.Split('\')[1] }
Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter = TRUE' | ? MACAddress | % { 'mc=' + $_.MACAddress.Replace(':', '') }
'os=' + (Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Cryptography).MachineGuid
PS

    # Full path: the first "powershell.exe" found in PATH could belong to someone else. Encoded, so no
    # quote of the script is lost on the way.
    my $powershell = ($ENV{SystemRoot} || 'C:\Windows') . '\System32\WindowsPowerShell\v1.0\powershell.exe';
    my $encoded = encode_base64(encode('UTF-16LE', $script), '');
    return map { /\A([a-z]{2})=(.*?)\s*\z/ ? [$1, $2] : () } split /\n/, `"$powershell" -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand $encoded 2>NUL`;
}

sub _read {
    my ($file) = @_;
    open my $handle, '<', $file or return '';
    local $/;
    my $text = <$handle> // '';
    $text =~ s/\A\s+|\s+\z//g;
    return $text;
}

sub _linux {
    my $dmi = '/sys/class/dmi/id';

    # The UUID and the serial of the board can only be read by root; without them the other parts are enough.
    (my $uuid = _read("$dmi/product_uuid")) =~ tr/-//d;
    my @parts = ([sm => $uuid], [bb => _read("$dmi/board_name") . '|' . _read("$dmi/board_serial")]);
    push @parts, map { m{/((?:nvme|ata|scsi|virtio)-(?!eui|nvme|.*-part[0-9]+\z)[^/]*)\z} ? [dk => $1] : () } glob '/dev/disk/by-id/*';
    push @parts, [cp => $1] if _read('/proc/cpuinfo') =~ /^model name\s*:\s*(.+)$/m;
    for my $device (glob '/sys/bus/pci/devices/*') {
        push @parts, [gp => join '', map { _read("$device/$_") } qw(vendor device subsystem_device)] if _read("$device/class") =~ /\A0x03/;
    }
    for my $file (glob '/sys/class/net/*/address') { (my $mac = _read($file)) =~ tr/://d; push @parts, [mc => $mac] }

    # In a container, share the file of the host: docker run -v /etc/machine-id:/etc/machine-id:ro
    push @parts, [os => _read('/etc/machine-id') || hostname()];
    return @parts;
}

sub _mac {
    my $board = `/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice`;
    my @parts = ([cp => scalar `/usr/sbin/sysctl -n machdep.cpu.brand_string`]);
    push @parts, [sm => $1] if $board =~ /"IOPlatformUUID" = "([^"]+)"/;
    push @parts, [bb => $1] if $board =~ /"IOPlatformSerialNumber" = "([^"]+)"/;
    for my $mac (`/sbin/ifconfig` =~ /^\s*ether ([0-9a-f:]{17})/mg) { $mac =~ tr/://d; push @parts, [mc => $mac] }
    return @parts;
}

1;
