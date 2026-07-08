package HZS::PIAuth;

use strict;
use warnings;

use Apache2::RequestRec ();
use Apache2::RequestUtil ();
use Apache2::Const -compile => qw(OK HTTP_UNAUTHORIZED);
use Apache2::Log;

use LWP::UserAgent;
use JSON qw(decode_json);

# Configure your privacyIDEA server and realm here
my $PI_URL   = 'http://192.168.10.171:5000/validate/check';
my $PI_REALM = 'defrealm';

sub handler {
    my $r = shift;

    # Get basic auth credentials from Apache
    my ($user, $pass) = $r->get_basic_auth_pw;
    unless (defined $user && defined $pass) {
        $r->note_basic_auth_failure;
        return Apache2::Const::HTTP_UNAUTHORIZED;
    }

    # Expect password in format: "password:otp"
    my ($password, $otp) = split /:/, $pass, 2;
    unless (defined $password && defined $otp && length $password && length $otp) {
        $r->log_error("privacyIDEA auth: invalid credential format, expected password:otp");
        $r->note_basic_auth_failure;
        return Apache2::Const::HTTP_UNAUTHORIZED;
    }

    # Build pass field for privacyIDEA: password + OTP (PIN disabled)
    my $pi_pass = $password . $otp;

    my $ua  = LWP::UserAgent->new(timeout => 5);
    my %form = (
        user  => $user,
        realm => $PI_REALM,
        pass  => $pi_pass,
    );

    my $resp = $ua->post($PI_URL, \%form);

    unless ($resp->is_success) {
        $r->log_error("privacyIDEA auth: HTTP error " . $resp->status_line);
        $r->note_basic_auth_failure;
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
        return Apache2::Const::OK;
    } else {
        my $msg = $json->{result}{error}{message} || 'authentication failed';
        $r->log_error("privacyIDEA auth: $msg");
        $r->note_basic_auth_failure;
        return Apache2::Const::HTTP_UNAUTHORIZED;
    }
}

1;
