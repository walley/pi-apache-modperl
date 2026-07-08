package HZS::PIAuth;

use strict;
use warnings;

use Apache2::RequestRec ();
use Apache2::RequestUtil ();
use Apache2::Const -compile => qw(OK HTTP_UNAUTHORIZED);
use Apache2::Log;
use Apache2::Access ();
use LWP::UserAgent;
use JSON qw(decode_json);
use Data::Dumper;
use Sys::Syslog;

my $PI_URL   = 'https://privacyidea.hasici-ol.cz/validate/check';
#my $PI_REALM = 'defrealm';
my $PI_REALM = "without2fa";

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
  ($rc, $pass) = $r->get_basic_auth_pw;

  if ($rc != Apache2::Const::OK) {
    syslog('info', "rc:$rc");
    closelog();
    return $rc; 
  }

  $user = $r->user();

  syslog('info', "u-p>$user-$pass.");

  my ($u, $p, $o) = &parse_input($user, $pass);

  if ($do_2fa) {
    # Expect password in format: "password:otp"
    my ($password, $otp) = split /:/, $pass, 2;
    unless (defined $password && defined $otp && length $password && length $otp) {
      $r->log_error("privacyIDEA auth: invalid credential format, expected password:otp");
      $r->note_basic_auth_failure;
      closelog();
      return Apache2::Const::HTTP_UNAUTHORIZED;
    }
    $pi_pass = $password . $otp;
  } else {
    $pi_pass = $pass;
  }

  # Build pass field for privacyIDEA: password + OTP (PIN disabled)

  my $ua  = LWP::UserAgent->new(timeout => 60);
  my %form = (
    user  => $user,
    realm => $PI_REALM,
    pass  => $pi_pass,
  );

  my $resp = $ua->post($PI_URL, \%form);

  unless ($resp->is_success) {
    $r->log_error("privacyIDEA auth: HTTP error " . $resp->status_line);
    $r->note_basic_auth_failure;
    closelog();
    return Apache2::Const::HTTP_UNAUTHORIZED;
  }

  my $json;
  eval { $json = decode_json($resp->decoded_content); 1 }
    or do {
      $r->log_error("privacyIDEA auth: invalid JSON response");
      $r->note_basic_auth_failure;
      return Apache2::Const::HTTP_UNAUTHORIZED;
    };

  # privacyIDEA success: result.status == true AND result.value == true
  my $status = $json->{result}{status};
  my $value  = $json->{result}{value};

  if ($status && $value) {
    # Authentication OK
    $r->user($user);
  } else {
    my $msg = $json->{result}{error}{message} || 'authentication failed';
    $r->log_error("privacyIDEA auth: $msg");
    $r->note_basic_auth_failure;
    return Apache2::Const::HTTP_UNAUTHORIZED;
  }

   closelog();
   return Apache2::Const::OK;
}

sub parse_input {
    my ($user, $pass) = @_;
    my ($u, $p, $o) = ("", "", "");  # Initialize all variables

    unless (defined $user && defined $pass) {
        return ("", "", "");
    }

    syslog('info', "u-p>$user-$pass.");

    if (index($user, ":") != -1) {
        # Split $user into $u and $o
        ($u, $o) = split /:/, $user, 2;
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

    syslog('info', "parse_input():u p o:$u.$p.$o.");
    return ($u, $p, $o);
}

#    $r->note_basic_auth_failure;
#    my $return_status = Apache2::Const::HTTP_UNAUTHORIZED;
#    closelog();
#    return Apache2::Const::HTTP_UNAUTHORIZED;

1;
