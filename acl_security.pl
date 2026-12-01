# acl_security.pl
# Access control options for the CrowdSec module

require 'crowdsec2-lib.pl';
our (%text);

# acl_security_form(&options)
# Output HTML for editing the module's access control options
sub acl_security_form
{
my ($o) = @_;
print &ui_table_row($text{'acl_edit'},
	&ui_yesno_radio("edit", $o->{'edit'} ? 1 : 0));
print &ui_table_row($text{'acl_services'},
	&ui_yesno_radio("services", $o->{'services'} ? 1 : 0));
print &ui_table_row($text{'acl_files'},
	&ui_yesno_radio("files", $o->{'files'} ? 1 : 0));
}

# acl_security_save(&options, &in)
# Parse the form for access control options
sub acl_security_save
{
my ($o, $in) = @_;
$o->{'edit'} = $in->{'edit'} ? 1 : 0;
$o->{'services'} = $in->{'services'} ? 1 : 0;
$o->{'files'} = $in->{'files'} ? 1 : 0;
}

1;
