#!/usr/bin/perl
# snapshot.pl
# Run hourly from cron : saves the bouncer traffic counters, so that the
# Remediation metrics page can show traffic per hour and per day

use strict;
use warnings;
our ($no_acl_check);
my $dir = $0;
$dir =~ s/\/[^\/]+$//;
chdir($dir) if ($dir && $dir ne $0);
$no_acl_check++;
$ENV{'WEBMIN_CONFIG'} ||= '/etc/webmin';
$ENV{'WEBMIN_VAR'} ||= '/var/webmin';
$ENV{'LIBROOT'} ||= '/usr/libexec/webmin';
$ENV{'PATH'} = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
require './crowdsec2-lib.pl'; ## no critic
&take_snapshot(300);
exit(0);
