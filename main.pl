#!/usr/bin/env perl
# perl main.pl --hash   prints the hash to approve in console > App settings > Program hash
use strict;
use warnings;

use Digest::SHA qw(sha256_hex);
use FindBin qw($RealBin);
use POSIX qw(strftime);
use lib "$RealBin/lib";

use CCLicenses::Client;
use CCLicenses::Config;
use CCLicenses::Guard;
use CCLicenses::Hardware;

my $KEY_FILE = 'license.key';
$| = 1;

if (grep { $_ eq '--hash' } @ARGV) {
    print program_hash(), "\n";
    exit 0;
}

my $key = -e $KEY_FILE ? read_file($KEY_FILE) : '';
if ($key !~ /\S/) {
    print 'License key: ';
    $key = <STDIN> // '';
}
$key =~ s/\A\s+|\s+\z//g;

my ($client, $guard);
if (!eval {
    $client = CCLicenses::Client->new(
        api_url    => $CCLicenses::Config::API_URL,
        app_name   => $CCLicenses::Config::APP_NAME,
        owner_id   => $CCLicenses::Config::OWNER_ID,
        public_key => $CCLicenses::Config::PUBLIC_KEY,
        tls_pins   => \@CCLicenses::Config::TLS_PINS,
    );
    $guard = CCLicenses::Guard->new(
        client       => $client,
        key          => $key,
        hwid         => CCLicenses::Hardware::id($CCLicenses::Config::APP_NAME),
        version      => $CCLicenses::Config::VERSION,
        program_hash => program_hash(),
        check_every  => $CCLicenses::Config::CHECK_EVERY,
    );
    $guard->start;
    1;
}) {
    my $error = $@;
    stop($error) if !ref $error;
    stop({denied => 'Access denied', untrusted => 'The license server cannot be trusted', network => 'Could not reach the license server'}->{$error->kind} . ": $error");
}

open my $file, '>', $KEY_FILE or die "Cannot save $KEY_FILE: $!\n";
print {$file} $key;    # remember it only after it worked
close $file;
print 'License active until ', strftime('%Y-%m-%d %H:%M', localtime $guard->expires_at), "\nRunning. Press Ctrl+C to exit.\n";

# ---- Your program starts here ----
# Tip: keep something it needs on the server, such as a variable or a file, and ask for it now:
#   my $settings = $client->variable('settings');
while (1) {
    eval { $guard->tick; 1 } or stop("License stopped: $@");    # in a real program: save your work first
    sleep 1;                                                    # the work of your program goes here
}

sub stop { my ($text) = @_; chomp $text; print STDERR "$text\n"; exit 1 }

sub read_file {
    my ($path) = @_;
    open my $handle, '<:raw', $path or die "Cannot read $path: $!\n";
    local $/;
    return <$handle> // '';
}

# SHA-256 of all the files of the program together.
sub program_hash {
    return sha256_hex(join '', map { sha256_hex(read_file($_)) } "$RealBin/main.pl", sort glob qq("$RealBin/lib/CCLicenses/*.pm"));
}
