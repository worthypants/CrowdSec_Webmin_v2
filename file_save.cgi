#!/usr/bin/perl
# file_save.cgi
# Save the profiles file or a notification plugin file, keeping a backup,
# and reload CrowdSec so that the change is used

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in);
&ReadParse();
&error_setup($text{'file_err'});
&require_edit('files');

my $file = $in{'file'} // '';
&indexof($file, &editable_files()) >= 0 || &error($text{'file_efile'});
my $data = $in{'data'} // '';
$data =~ s/\r//g;
$data .= "\n" if ($data ne '' && $data !~ /\n$/);
$data =~ /\S/ || &error($text{'file_eempty'});
$data =~ /\t/ && &error($text{'file_etab'});

&lock_file($file);
&copy_source_dest($file, $file.'.webmin-bak');
&write_file_contents($file, $data);
&unlock_file($file);
&webmin_log('save', 'file', $file);

if ($in{'reload'}) {
	my $out = &backquote_logged("systemctl reload crowdsec 2>&1 </dev/null");
	if ($?) {
		# Put the old file back, as CrowdSec refused the new one
		&lock_file($file);
		&copy_source_dest($file.'.webmin-bak', $file);
		&unlock_file($file);
		&backquote_command("systemctl reload crowdsec 2>&1 </dev/null");
		&error(&text('file_ereload', &html_escape($out)));
		}
	}
&redirect('notifications.cgi');
