package CCLicenses::Client;

# Client for the CCLicenses API v1. Each session creates its own Ed25519 key pair and signs every
# request; every answer must be signed with the key of your application.

use strict;
use warnings;

use Crypt::PK::Ed25519;
use Digest::SHA qw(sha256 sha256_hex);
use HTTP::Tiny;
use JSON::PP;
use MIME::Base64 qw(encode_base64);

# Every error is an object with a kind and a message. The kinds are:
#   denied     the server answered, and the answer is no: wrong key, expired, banned, other computer...
#   untrusted  the answer cannot be trusted. Treat it as an attack, never as a network problem.
#   network    the server could not be reached.
sub _fail { my ($kind, $message) = @_; die CCLicenses::Error->new($kind, $message) }

sub new {
    my ($class, %options) = @_;
    my ($scheme, $host) = $options{api_url} =~ m{^(\w+)://([^/:]+)} or die "The API address is not valid.\n";
    die "The API address must use https.\n" if $scheme ne 'https' && $host ne '127.0.0.1' && $host ne 'localhost';
    die "Set the 64-character public key of your application.\n" if $options{public_key} !~ /\A[0-9a-f]{64}\z/;
    my $self = bless {%options, tls_pins => $options{tls_pins} || []}, $class;
    $self->{server_key} = Crypt::PK::Ed25519->new->import_key_raw(pack('H*', $options{public_key}), 'public');
    return $self;
}

# Opens a session. It does not grant access by itself: sign in afterwards.
sub hello {
    my ($self, $version, $program_hash) = @_;
    $self->{key}     = Crypt::PK::Ed25519->new->generate_key;
    $self->{cpub}    = unpack 'H*', $self->{key}->export_key_raw('public');
    $self->{counter} = 0;
    $self->{sid}     = $self->_post(type => 'hello', cver => $version, chash => $program_hash // '')->{sid};
    return;
}

# Signs in with a license key. The first time, the key is activated for this computer.
sub license { my ($self, $key, $hwid) = @_; return $self->_call('license', key => $key, hwid => $hwid) }

# Creates a user with a password, using a key nobody has used.
sub register { my ($self, $user, $pass, $key, $hwid) = @_; return $self->_call('register', username => $user, pass => $pass, key => $key, hwid => $hwid) }
sub login { my ($self, $user, $pass, $hwid, $code) = @_; return $self->_call('login', username => $user, pass => $pass, hwid => $hwid, code => $code // '') }

# Asks again if the license is still valid.
sub check { my ($self) = @_; return $self->_call('check') }

# Counts this computer against "Devices per user".
sub register_device { my ($self) = @_; return $self->_call('device') }

# Reads a value you created in console > Variables.
sub variable { my ($self, $id) = @_; return $self->_call('var', varid => $id)->{message} }

# Link to a file you added in console > Files. It works once and lasts 60 seconds.
sub file_url { my ($self, $id) = @_; return $self->_call('file', fileid => $id)->{url} }
sub log { my ($self, $message) = @_; return $self->_call('log', message => $message) }
sub logout { my ($self) = @_; return $self->_call('logout') }

sub _call {
    my ($self, $type, @fields) = @_;
    die "Call hello first.\n" if !$self->{sid};
    my $body    = _form(@fields);
    my $counter = ++$self->{counter};

    # These six lines, in this order, are what the server verifies.
    my $message = join "\n", 'CCL1', $type, $self->{sid}, $counter, $self->{nonce}, sha256_hex($body);
    my $signature = unpack 'H*', $self->{key}->sign_message($message);
    return $self->_post(type => $type, sid => $self->{sid}, ctr => $counter, n => $self->{nonce}, sig => $signature, p => $body);
}

sub _post {
    my ($self, @form) = @_;
    my $answer = $self->_send(_form(@form, app => $self->{app_name}, ownerid => $self->{owner_id}, cpub => $self->{cpub}));
    my ($raw, $headers) = ($answer->{content}, $answer->{headers});
    my ($timestamp, $signature) = map { $headers->{$_} // '' } qw(x-signature-timestamp x-signature-ed25519);

    # An unsigned 5xx comes from a proxy or a server that is down: a connection problem, not an answer.
    _fail(network => "The license server is not available ($answer->{status}).") if $answer->{status} >= 500 && $signature eq '';
    _fail(denied => 'Application not found. Check $APP_NAME and $OWNER_ID.') if $raw eq 'CC_INVALID_APP';

    # Verify the exact bytes received, before reading anything from them.
    $self->_verify($timestamp, $signature, $raw);
    my $data = decode_json($raw);
    _fail(untrusted => 'The answer belongs to another application.') if ($data->{ownerid} // '') ne $self->{owner_id};
    $self->{nonce} = $data->{n} if $data->{n};
    _fail(denied => $data->{message} // 'Request rejected.') if !$data->{success};
    return $data;
}

sub _verify {
    my ($self, $timestamp, $signature, $body) = @_;
    _fail(untrusted => 'The answer is not signed.') if $timestamp !~ /\A[0-9]{10}\z/ || $signature !~ /\A[0-9a-f]{128}\z/;

    # An old answer could have been recorded while the license was still valid.
    _fail(untrusted => 'The answer is too old. Check the date and time of this computer.') if abs(time - $timestamp) > 60;
    _fail(untrusted => 'The signature of the answer is not valid.') if !$self->{server_key}->verify_message(pack('H*', $signature), $timestamp . $body);
    return;
}

sub _send {
    my ($self, $body) = @_;
    my ($pinned, $refused, $pins) = (0, 0, $self->{tls_pins});
    my %ssl;
    if (@$pins) {
        # Called once for each certificate, from the root to the one of the server, after its normal checks.
        $ssl{SSL_verify_callback} = sub {
            my ($ok, undef, undef, undef, $certificate, $depth) = @_;
            $pinned = 1 if grep { $_ eq _pin_of($certificate) } @$pins;
            return $ok if !$ok || $pinned || $depth > 0;
            $refused = 1;
            return 0;    # stops the connection before anything is sent
        };
    }
    my $http = HTTP::Tiny->new(agent => 'CCLicenses-Perl/1.0', timeout => 15, max_redirect => 0, verify_SSL => 1, SSL_options => \%ssl);
    my $answer = $http->post($self->{api_url}, {content => $body, headers => {'content-type' => 'application/x-www-form-urlencoded'}});
    _fail(untrusted => 'The certificate of the server does not match the pinned keys.') if $refused;
    if ($answer->{status} == 599) {    # HTTP::Tiny uses 599 for its own errors
        (my $reason = $answer->{content}) =~ s/\s+/ /g;
        _fail(network => $reason);
    }
    return $answer;
}

# Same value as: openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
sub _pin_of { my ($certificate) = @_; return encode_base64(sha256(Net::SSLeay::X509_get_X509_PUBKEY($certificate)), '') }

sub _form {
    my @fields = @_;
    my @pairs;
    while (my ($name, $value) = splice @fields, 0, 2) {
        utf8::encode($value) if utf8::is_utf8($value);
        $value =~ s/([^A-Za-z0-9._~-])/sprintf '%%%02X', ord $1/ge;
        push @pairs, "$name=$value";
    }
    return join '&', @pairs;
}

package CCLicenses::Error;

use overload '""' => sub { $_[0]{message} }, fallback => 1;

sub new { my ($class, $kind, $message) = @_; return bless {kind => $kind, message => $message}, $class }
sub kind { return $_[0]{kind} }

1;
