#!/usr/bin/perl
# snapshot_save.cgi
# Turn the hourly traffic snapshots on or off

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in, $module_root_directory, $CRON_FILE);
&ReadParse();
&error_setup($text{'met_snap_err'});
&require_edit();

if ($in{'enable'}) {
	my $script = "$module_root_directory/snapshot.pl";
	-r $script || &error($text{'met_snap_escript'});
	$script =~ /^[\w.\/\-]+$/ || &error($text{'met_snap_escript'});
	&lock_file($CRON_FILE);
	&write_file_contents($CRON_FILE,
		"# Managed by the Webmin CrowdSec module (Remediation metrics page)\n".
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n".
		"7 * * * * root /usr/bin/perl $script >/dev/null 2>&1\n");
	chmod(0644, $CRON_FILE);
	&unlock_file($CRON_FILE);
	&take_snapshot(300);
	&webmin_log('enable', 'snapshots');
	}
else {
	&lock_file($CRON_FILE);
	unlink($CRON_FILE);
	&unlock_file($CRON_FILE);
	&webmin_log('disable', 'snapshots');
	}
&redirect('metrics.cgi');
