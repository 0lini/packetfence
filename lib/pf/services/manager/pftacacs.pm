package pf::services::manager::pftacacs;
=head1 NAME

pf::services::manager::pftacacs - The service manager for the pftacacs service

=cut

=head1 DESCRIPTION

pf::services::manager::pftacacs

Manages pftacacs, the TACACS+ server. It listens on the ports of the tacacs
section of pf.conf and is only managed when services.pftacacs is enabled.

=cut

use strict;
use warnings;
use Moo;
use pf::cluster;

extends 'pf::services::manager';
with 'pf::services::manager::roles::env_golang_service';

has '+name' => ( default => sub { 'pftacacs' } );

=head2 env_golang_service_service_env

The log level of the daemon follows the one of the systemd unit

=cut

sub env_golang_service_service_env {
  return { LOG_LEVEL => ($ENV{LOG_LEVEL} || "INFO") };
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
