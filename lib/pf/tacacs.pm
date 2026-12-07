package pf::tacacs;

=head1 NAME

pf::tacacs - Authentication and authorization of the TACACS+ users

=cut

=head1 DESCRIPTION

pf::tacacs is used by pftacacs, through pf::api, to authenticate the
administrators of the network devices and to find their TACACS+ profile.

The user is authenticated against the internal authentication sources. Its
profile comes from the first administration rule with a set_tacacs_profile
action that matches. A user without a profile is rejected.

When the authentication rule that matches the user has a trigger_radius_mfa
action, the user also has to pass the multi-factor authentication.

The answers are hashes with a status (pass, fail, otp_required or error), the
profile on success, a message that can be shown to the user and a reason that
is only meant for the audit log.

=cut

use strict;
use warnings;

use pf::log;
use pf::constants qw($TRUE $FAKE_MAC);
use pf::constants::realm;
use pf::config qw(%ConfigTacacsProfiles);
use pf::util qw(strip_username);
use pf::authentication;
use pf::Authentication::constants;
use pf::Connection::ProfileFactory;
use pf::factory::mfa;

our $STATUS_PASS = 'pass';
our $STATUS_FAIL = 'fail';
our $STATUS_OTP_REQUIRED = 'otp_required';
our $STATUS_ERROR = 'error';

our $CONNECTION_TYPE = 'CLI-Access';
our $OTP_PROMPT = 'Verification code: ';

=head1 METHODS

=head2 new

=cut

sub new {
    my ($class) = @_;
    return bless {}, $class;
}

=head2 login

Authenticate a user who logs in a network device.

The arguments are username, password, otp (the verification code typed by the
user when it was asked for), interactive (true when the user can be prompted
for a code), switch_id, switch_ip, rem_addr and port.

=cut

sub login {
    my ($self, $args) = @_;
    my $logger = get_logger();
    my $username = $args->{username};
    my $password = $args->{password};
    my $otp = $args->{otp};
    return _fail("no username") unless defined $username && length $username;
    return _fail("no password") unless defined $password && length $password;

    my @sources = $self->sources($args);

    # Without a prompt the code can only come with the password
    if (!$args->{interactive} && !(defined $otp && length $otp)) {
        my $mfa = $self->mfa(\@sources, $username, {});
        if (defined $mfa && $self->mfa_needs_code($mfa)) {
            ($password, $otp) = $self->split_password($mfa, $password);
        }
    }

    my ($result, $message, $source_id, $extra) = pf::authentication::authenticate(
        {
            username   => $username,
            password   => $password,
            rule_class => $Rules::ADMIN,
            context    => $pf::constants::realm::RADIUS_CONTEXT,
        },
        @sources
    );
    unless (defined $result && $result == $TRUE && defined $source_id) {
        $logger->info("User $username tried to login in $args->{switch_id} with TACACS+ but authentication failed");
        return _fail("rejected by the authentication sources");
    }
    $extra //= {};

    my $profile = $self->profile_from_source($source_id, $username, $extra);
    unless (defined $profile) {
        $logger->info("User $username authenticated on source $source_id but no administration rule gives a TACACS+ profile");
        return _fail("no administration rule of the source $source_id gives a TACACS+ profile to the user");
    }
    unless (exists $ConfigTacacsProfiles{$profile}) {
        $logger->error("User $username matched the TACACS+ profile $profile which doesn't exist");
        return _fail("the TACACS+ profile $profile doesn't exist");
    }

    my $mfa = $self->mfa($source_id, $username, $extra);
    if (defined $mfa) {
        my $answer = $self->check_mfa($mfa, $username, $otp, $args->{interactive});
        return $answer if defined $answer;
    }

    $logger->info("User $username logged in $args->{switch_id} with the TACACS+ profile $profile");
    return { status => $STATUS_PASS, profile => $profile };
}

=head2 authorize

Find the TACACS+ profile of a user without authenticating it. It is used to
authorize the users pftacacs didn't authenticate recently.

The arguments are username and switch_id.

=cut

sub authorize {
    my ($self, $args) = @_;
    my $username = $args->{username};
    return _fail("no username") unless defined $username && length $username;

    foreach my $source ($self->sources($args)) {
        my $profile = eval { $self->profile_from_source([$source], $username, {}) };
        if ($@) {
            get_logger()->warn("Unable to match $username in the source " . $source->id . ": $@");
            next;
        }
        next unless defined $profile;
        unless (exists $ConfigTacacsProfiles{$profile}) {
            return _fail("the TACACS+ profile $profile doesn't exist");
        }
        return { status => $STATUS_PASS, profile => $profile };
    }

    return _fail("no administration rule gives a TACACS+ profile to the user");
}

=head2 sources

The authentication sources to use for a user, selected the same way they are
for the CLI access with RADIUS: the internal sources of the connection profile
that matches, filtered by the realm of the user.

=cut

sub sources {
    my ($self, $args) = @_;
    my ($stripped_user_name, $realm) = strip_username($args->{username});
    $realm = lc($realm) if defined $realm;
    my $options = {
        last_connection_type => $CONNECTION_TYPE,
        last_switch          => $args->{switch_id},
        realm                => $realm,
    };
    my $profile = pf::Connection::ProfileFactory->instantiate($FAKE_MAC, $options);
    my @sources = $profile->getFilteredAuthenticationSources($stripped_user_name, $realm);
    @sources = @{ pf::authentication::getInternalAuthenticationSources() } unless @sources;
    return @sources;
}

=head2 profile_from_source

The TACACS+ profile given to a user by the administration rules of a source,
or of the first source of a list that has a matching rule.

=cut

sub profile_from_source {
    my ($self, $source_id, $username, $extra) = @_;
    my $matched = pf::authentication::match2(
        $source_id,
        {
            username   => $username,
            rule_class => $Rules::ADMIN,
            context    => $pf::constants::realm::RADIUS_CONTEXT,
            action     => $Actions::SET_TACACS_PROFILE,
        },
        $extra
    );
    return undef unless $matched;
    my $profile = $matched->{values}{$Actions::SET_TACACS_PROFILE};
    return (defined $profile && length $profile) ? $profile : undef;
}

=head2 mfa

The multi-factor authentication the user has to pass, if any. It is the one of
the trigger_radius_mfa action of the authentication rule matching the user.

=cut

sub mfa {
    my ($self, $source_id, $username, $extra) = @_;
    my $matched = eval {
        pf::authentication::match2(
            $source_id,
            {
                username   => $username,
                rule_class => $Rules::AUTH,
                context    => $pf::constants::realm::RADIUS_CONTEXT,
            },
            $extra
        );
    };
    return undef unless $matched;
    my $mfa_id = $matched->{values}{$Actions::TRIGGER_RADIUS_MFA};
    return undef unless defined $mfa_id && length $mfa_id;
    return pf::factory::mfa->new($mfa_id);
}

=head2 mfa_needs_code

Does the method of the multi-factor authentication need a code typed by the user

=cut

sub mfa_needs_code {
    my ($self, $mfa) = @_;
    my $method = $mfa->radius_mfa_method // '';
    return $method ne 'push';
}

=head2 split_password

Split a password followed by a verification code. The password is returned
alone when it doesn't contain the separator of the multi-factor authentication.

=cut

sub split_password {
    my ($self, $mfa, $password) = @_;
    my $split_char = $mfa->can('split_char') ? $mfa->split_char : undef;
    return ($password, undef) unless defined $split_char && length $split_char;
    my $index = rindex($password, $split_char);
    return ($password, undef) if $index <= 0;
    return (substr($password, 0, $index), substr($password, $index + length($split_char)));
}

=head2 check_mfa

Check the multi-factor authentication of an authenticated user. Returns undef
when it passed, the answer to give otherwise.

=cut

sub check_mfa {
    my ($self, $mfa, $username, $otp, $interactive) = @_;
    my $logger = get_logger();
    my $method = $mfa->radius_mfa_method // '';

    unless (defined $otp && length $otp) {
        if ($method eq 'push') {
            # The provider waits for the user to approve the notification
            my ($result, $message) = $mfa->check_user($username, "");
            return undef if defined $result && $result == $TRUE;
            return _fail("multi-factor authentication failed: " . ($message // 'push refused'));
        }
        unless ($interactive) {
            return _fail("a verification code is required and wasn't given with the password");
        }
        if ($method eq 'sms' || $method eq 'phone') {
            # Ask the provider to send the code to the user
            eval { $mfa->check_user($username, undef) };
            $logger->warn("Unable to trigger the $method verification of $username: $@") if $@;
        }
        return { status => $STATUS_OTP_REQUIRED, prompt => $OTP_PROMPT };
    }

    my ($result, $message) = $mfa->check_user($username, $otp);
    return undef if defined $result && $result == $TRUE;
    $logger->info("Verification code of $username refused: " . ($message // ''));
    return _fail("verification code refused" . (defined $message ? ": $message" : ''));
}

=head2 _fail

=cut

sub _fail {
    my ($reason) = @_;
    return { status => $STATUS_FAIL, reason => $reason };
}

=head1 AUTHOR

Inverse inc. <info@inverse.ca>

=head1 COPYRIGHT

Copyright (C) 2005-2026 Inverse inc.

=head1 LICENSE

This program is free software; you can redistribute it and/or
modify it under the terms of the GNU General Public License
as published by the Free Software Foundation; either version 2
of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; if not, write to the Free Software
Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301,
USA.

=cut

1;
