package HZS::PIAuth;

use strict;
use warnings;

use Apache2::RequestRec ();
use Apache2::RequestUtil ();
use Apache2::Const -compile => qw(
    :cmd_how :common :config :conn_keepalive :context 
    :filter_type :http :input_mode :log :methods :mpmq 
    :options :override :platform :remotehost :satisfy :types :proxy
);
use Apache2::Log;
use Apache2::Access ();
use LWP::UserAgent;
use JSON qw(decode_json);
use Data::Dumper;
use Sys::Syslog;

my $PI_URL   = 'https://privacyidea.hasici-ol.cz/validate/check';

my $PI_REALM = "without2fa";

#my $PI_REALM = 'defrealm';
#my $PI_REALM = "2fa";

my $do_2fa = 0;
my $retun_status = Apache2::Const::OK;
my $r;

sub handler {
  my $pi_pass;
  my $user;
  my $pass;
  my $rc;
  my $ok;


  $ok = 1;
  openlog('PIAuth', 'cons,pid', 'local2');

  $r = shift;

  if (!$r->is_initial_req) {
    syslog('info', "non initial request");
    if ($r->main) {
        $r->log_error("Subrequest parent URI: " . $r->main->uri);
    }
    # Check if the parent/initial request already has an authorized user
    my $main_r = $r->main || $r->prev;
    if ($main_r && $main_r->user) {
      $r->user($main_r->user); # Pass the user context down
      syslog('info', "keeping user as " . $r->user);
      closelog();
      return Apache2::Const::OK; # Safe to return OK now
    }
    closelog();
    return Apache2::Const::DECLINED;
  }

  ($rc, $pass) = $r->get_basic_auth_pw;

  if ($rc != Apache2::Const::OK) {
    syslog('info', "rc:$rc");
    closelog();
    return $rc;
  }

  $user = $r->user();

  syslog('info', "Obtained u-p>($user-$pass).");

  my ($u, $p, $o) = &parse_input($user, $pass);

  if ($do_2fa or $o ne "") {
    unless (defined $p && defined $o && length $p && length $o) {
      $r->log_error("privacyIDEA invalid credential format, expected password:otp");
      $r->note_basic_auth_failure;
      closelog();
      return Apache2::Const::HTTP_UNAUTHORIZED;
    }
#    $pi_pass = $p . $o;
    $pi_pass = $o . $p;
    $PI_REALM = "2fa";
  } else {
    $pi_pass = $p;
  }


  my $ua  = LWP::UserAgent->new(timeout => 60);
  my %form = (
    user  => $u,
    realm => $PI_REALM,
    pass  => $pi_pass,
  );

  syslog('info', "POST data" . Dumper(\%form));

  my $resp = $ua->post($PI_URL, \%form);
  syslog('info', "POST res status " . $resp->status_line);
  syslog('info', "POST res content " . $resp->content);

  if ($resp->is_success) {
    syslog('info', "POST successfull");
  } else {
    $r->log_error("POST unsuccessful");
    $r->note_basic_auth_failure;
    closelog();
    return Apache2::Const::HTTP_UNAUTHORIZED;
  }

  my $json;
  eval { $json = decode_json($resp->decoded_content); 1 } or do {
    $r->log_error("invalid JSON response");
    syslog('info', "invalid JSON response");
    $r->note_basic_auth_failure;
    return Apache2::Const::HTTP_UNAUTHORIZED;
  };

  # privacyIDEA success: result.status == true AND result.value == true
  my $status = $json->{result}{status};
  my $value  = $json->{result}{value};

  syslog('info', "json status " . $status);
  syslog('info', "json value " . $value);

  if ($status && $value) {
    syslog('info', "OK for $user");
    $r->user($user);
    closelog();
    return Apache2::Const::OK;
  } else {
    my $msg = $json->{result}{error}{message} || 'authentication failed';
    my $detail = $json->{detail}{message};
    $r->log_error("privacyIDEA $msg");
    syslog('info', "Failed for $user:$detail");
    syslog('info', "Failed for $user:$msg");
    $r->note_basic_auth_failure;
    closelog();
    return Apache2::Const::HTTP_UNAUTHORIZED;
  }

}

sub parse_input {
    my ($user, $pass) = @_;
    my ($u, $p, $o) = ("", "", "");  # Initialize all variables

    unless (defined $user && defined $pass) {
        return ("", "", "");
    }

    syslog('info', "parse_input:u-p>$user-$pass.");

    if (index($user, " ") != -1) {
        # Split $user into $u and $o
        ($u, $o) = split / /, $user, 2;
        $p = $pass;  # Copy $pass to $p
    }
    elsif (index($pass, ":") != -1) {
        # Split $pass into $p and $o
        ($p, $o) = split /:/, $pass, 2;
        $u = $user;  # Copy $user to $u
    }
    else {
        # No colon in either: copy $user to $u and $pass to $p
        $u = $user;
        $p = $pass;
    }

    syslog('info', "parse_input():u.p.o ($u.$p.$o)");
    return ($u, $p, $o);
}

#    $r->note_basic_auth_failure;
#    my $return_status = Apache2::Const::HTTP_UNAUTHORIZED;
#    closelog();
#    return Apache2::Const::HTTP_UNAUTHORIZED;

1;
