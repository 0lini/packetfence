package pfconfig::namespaces::config::TacacsProfiles;

=head1 NAME

pfconfig::namespaces::config::TacacsProfiles

=cut

=head1 DESCRIPTION

pfconfig::namespaces::config::TacacsProfiles

This module creates the configuration hash associated to tacacs_profiles.conf

The attributes and the commands rules are written one per line in the
configuration file, they are exposed as lists.

=cut

use strict;
use warnings;

use pfconfig::namespaces::config;
use pf::file_paths qw($tacacs_profiles_config_file);

use base 'pfconfig::namespaces::config';

sub init {
    my ($self) = @_;
    $self->{file} = $tacacs_profiles_config_file;
}

sub build_child {
    my ($self) = @_;

    my %tmp_cfg = %{ $self->{cfg} };
    $self->cleanup_whitespaces( \%tmp_cfg );

    foreach my $section ( keys %tmp_cfg ) {
        my $profile = $tmp_cfg{$section};
        my $level = $profile->{privilege_level};
        $profile->{privilege_level} = (defined $level && $level =~ /^\d+$/) ? $level + 0 : 0;
        $profile->{default_action} = lc($profile->{default_action} // 'deny');
        foreach my $field (qw(attributes commands)) {
            $profile->{$field} = lines($profile->{$field});
        }
    }

    return \%tmp_cfg;
}

=head2 lines

Split a multi lines value in a list of lines, without the empty ones

=cut

sub lines {
    my ($value) = @_;
    return [] unless defined $value;
    $value = join("\n", @$value) if ref($value) eq 'ARRAY';
    return [ grep { length $_ } map { s/^\s+|\s+$//gr } split(/\r?\n/, $value) ];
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

# vim: set shiftwidth=4:
# vim: set expandtab:
# vim: set backspace=indent,eol,start:
