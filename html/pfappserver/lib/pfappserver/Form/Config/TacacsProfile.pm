package pfappserver::Form::Config::TacacsProfile;

=head1 NAME

pfappserver::Form::Config::TacacsProfile - Web form for a TACACS+ profile

=head1 DESCRIPTION

Form definition to create or update a TACACS+ profile.

=cut

use HTML::FormHandler::Moose;
extends 'pfappserver::Base::Form';
with 'pfappserver::Base::Form::Role::Help';

use pf::config;
use pf::util;

our $MAX_ATTRIBUTE_LENGTH = 255;

## Definition
has_field 'id' =>
  (
   type => 'Text',
   label => 'Profile',
   required => 1,
   messages => { required => 'Please specify the name of the TACACS+ profile.' },
   apply => [ pfappserver::Base::Form::id_validator('profile name') ],
   tags => {
      option_pattern => \&pfappserver::Base::Form::id_pattern,
   },
  );

has_field 'description' =>
  (
   type => 'Text',
   label => 'Description',
  );

has_field 'privilege_level' =>
  (
   type => 'PosInteger',
   label => 'Privilege level',
   required => 1,
   default => 1,
   range_start => 0,
   range_end => 15,
   tags => { after_element => \&help,
             help => 'Privilege level granted to the user, from 0 to 15. It is sent as priv-lvl when a shell session starts and is the highest level the user can enable.' },
  );

has_field 'default_action' =>
  (
   type => 'Select',
   label => 'Default action for commands',
   required => 1,
   default => 'deny',
   options => [
       { value => 'deny', label => 'Deny' },
       { value => 'permit', label => 'Permit' },
   ],
   tags => { after_element => \&help,
             help => 'What to do with a command no rule matches.' },
  );

has_field 'attributes' =>
  (
   type => 'TextArea',
   label => 'Attributes',
   tags => { after_element => \&help,
             help => 'One attribute per line, as name=value (mandatory) or name*value (optional). Prefix a line with [service] to only send it for that service, for example: [junos-exec] local-user-name=admin. priv-lvl is sent automatically for the shell service.' },
  );

has_field 'commands' =>
  (
   type => 'TextArea',
   label => 'Commands rules',
   tags => { after_element => \&help,
             help => "One rule per line, as 'permit <regex>' or 'deny <regex>'. The regular expression must match the whole command line (command and arguments separated by single spaces). The first matching rule wins; the default action applies when no rule matches." },
  );

=head2 Methods

=over

=item validate

Make sure the attributes and the commands rules can be used by pftacacs, a
profile it can't use denies everything.

=cut

sub validate {
    my $self = shift;
    my $value = $self->value;

    my $line_number = 0;
    foreach my $line (_lines($value->{attributes})) {
        $line_number++;
        my $attribute = $line;
        $attribute =~ s/^\[[^\]\s]+\]\s*//;
        if ($attribute !~ /^[^=*\s][^=*]*[=*]/) {
            $self->field('attributes')->add_error("Line $line_number must be written as name=value or name*value");
        }
        elsif (length($attribute) > $MAX_ATTRIBUTE_LENGTH) {
            $self->field('attributes')->add_error("Line $line_number is longer than $MAX_ATTRIBUTE_LENGTH characters");
        }
    }

    $line_number = 0;
    foreach my $line (_lines($value->{commands})) {
        $line_number++;
        if ($line !~ /^(?:permit|deny)\s+(\S.*)$/i) {
            $self->field('commands')->add_error("Line $line_number must start with permit or deny followed by a regular expression");
            next;
        }
        my $regex = $1;
        # pftacacs uses RE2 which accepts less than Perl does, this only catches the obvious mistakes
        if (!defined eval { qr/$regex/ } || $regex =~ /\(\?[=!<]|\\[1-9]/) {
            $self->field('commands')->add_error("Line $line_number isn't a valid regular expression (lookarounds and backreferences aren't supported)");
        }
    }
}

=item _lines

The lines of a multi lines value, without the empty ones and the comments

=cut

sub _lines {
    my ($value) = @_;
    return () unless defined $value;
    return grep { length $_ && $_ !~ /^#/ } map { s/^\s+|\s+$//gr } split(/\r?\n/, $value);
}

=back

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

__PACKAGE__->meta->make_immutable unless $ENV{"PF_SKIP_MAKE_IMMUTABLE"};

1;
