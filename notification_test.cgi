#!/usr/bin/perl
# notification_test.cgi
# Send a test alert through one notification plugin

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in);
&ReadParse();
&error_setup($text{'notif_test_err'});
&require_edit();

my $name = $in{'name'} // '';
$name =~ /^[\w.\-]+$/ || &error($text{'notif_ename'});
my ($rc, $out) = &cscli_run('notifications', 'test', $name);
&webmin_log('test', 'notification', $name);
&result_page('notifications', &text('notif_tested', $name), !$rc, $out,
	     'notifications.cgi', $text{'notif_return'});
