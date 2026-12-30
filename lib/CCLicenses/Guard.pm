package CCLicenses::Guard;

# Signs in and keeps checking while the program runs, so a ban, a pause or the end of the license
# takes effect in about a minute and not at the next start.
#
# Call tick() often, for example in each turn of your main loop. It only connects when it is time to
# check again.

use strict;
use warnings;

use List::Util qw(max);

use constant ALLOWED_NETWORK_FAILURES => 5;

sub new { my ($class, %options) = @_; return bless {%options, failures => 0}, $class }

# Dies if the license is not valid or the server cannot be reached. Do not start without it.
sub start {
    my ($self) = @_;
    $self->{client}->hello($self->{version}, $self->{program_hash});
    $self->_read_expiry($self->{client}->license($self->{key}, $self->{hwid}));
    $self->{client}->register_device;
    $self->{next_check} = time + $self->{check_every};
    return;
}

# Dies when the program must stop working.
sub tick {
    my ($self) = @_;
    return if time < $self->{next_check};
    $self->{next_check} = time + $self->{check_every};
    return $self->{failures} = 0 if eval { $self->_read_expiry($self->{client}->check); 1 };
    die $@ if _kind($@) eq 'untrusted';

    # The session may just have ended. A new sign-in tells whether the license is still good.
    return $self->{failures} = 0 if eval { $self->start; 1 };
    die $@ if _kind($@) ne 'network' || ++$self->{failures} >= ALLOWED_NETWORK_FAILURES;
    return;
}

sub expires_at { return $_[0]{expires_at} }

sub _read_expiry { my ($self, $data) = @_; $self->{expires_at} = max(map { $_->{expiry} } @{$data->{info}{subscriptions}}); return }
sub _kind { my ($error) = @_; return ref $error ? $error->kind : '' }

1;
