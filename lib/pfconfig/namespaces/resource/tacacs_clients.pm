package pfconfig::namespaces::resource::tacacs_clients;

=head1 NAME

pfconfig::namespaces::resource::tacacs_clients

=cut

=head1 DESCRIPTION

pfconfig::namespaces::resource::tacacs_clients

This module creates the list of the switches that have TACACS+ enabled, with
what pftacacs needs to know about them. The id of a switch is its section in
switches.conf, an IP address or a network.

=cut

use strict;
use warnings;
use pf::util;

use base 'pfconfig::namespaces::resource';

sub init {
    my ($self) = @_;
    $self->{switches} = $self->{cache}->get_cache('config::Switch');
}

sub build {
    my ($self) = @_;
    my @clients;
    foreach my $id ( sort keys %{ $self->{switches} } ) {
        next if $id =~ /^(group |default$)/;
        my $switch = $self->{switches}->{$id};
        next unless isenabled( $switch->{tacacsAccess} );
        push @clients, {
            id          => $id,
            secret      => $switch->{tacacsSecret} // '',
            group       => $switch->{group} // '',
            type        => $switch->{type} // '',
            description => $switch->{description} // '',
        };
    }
    return \@clients;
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
