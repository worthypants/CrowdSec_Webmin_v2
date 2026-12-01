#!/usr/bin/perl
# file_edit.cgi
# Edit the profiles file or a notification plugin file

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in);
&ReadParse();
&require_edit('files');

my @files = &editable_files();
my $file = $in{'file'} // $files[0];
&indexof($file, @files) >= 0 || &error($text{'file_efile'});

&page_header('notifications', &html_escape($file));
print &ui_breadcrumb([ [ $text{'nav_notifications'}, 'notifications.cgi' ],
		       { 'label' => $file } ]);
print &ui_form_start('file_edit.cgi', 'get').
      &ui_cluster([ &ui_select('file', $file, [ map { [ $_, $_ ] } @files ]),
		    &ui_action_button($text{'file_open'}, 'neutral',
				      { 'type' => 'submit', 'icon' => 'file' }) ],
		  { 'class' => 'ui_cluster_small', 'gap' => '6px' }).
      &ui_form_end();
print &ui_form_start('file_save.cgi', 'post');
print &ui_hidden('file', $file);
print &ui_table_start(&text('file_editing', &html_escape($file)), 'width=100%', 2);
print &ui_table_row(undef, &ui_textarea('data', &read_file_contents($file) // '',
					 30, 100, 'off'), 2);
print &ui_table_row($text{'file_reload'},
	&ui_toggle({ 'name' => 'reload', 'checked' => 1, 'state' => 'primary',
		     'label' => $text{'file_reload_desc'} }));
print &ui_table_end();
print &ui_form_end([ [ undef, $text{'save'} ] ]);
print &ui_note($text{'file_backup_note'});
&page_footer('notifications.cgi', $text{'notif_return'});
