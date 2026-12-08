package BXTAuth;

require HTTP::Request;

use JSON::PP qw(encode_json decode_json);
use LWP::UserAgent;
use URI::Escape;
use Time::Piece;
use Win32;

$Initialized = 0;
my $sessionid = "Null Session";

my $name = "";
my $ownerid = "";
my $version = "1.0";

$AppInfo{'numUsers'} = "";
$AppInfo{'numOnlineUsers'} = "";
$AppInfo{'numKeys'} = "";
$AppInfo{'version'} = $version;
$AppInfo{'customerPanelLink'} = "";

$user_data{'username'} = "";
$user_data{'ip'} = "";
$user_data{'hwid'} = "";
$user_data{'createdate'} = "";
$user_data{'lastlogin'} = "";

%user_data_Subscriptions = ( );

sub Api {
    $appname = $_[0];
    $appownerid = $_[1];
    $appsecret = $_[2];
    $appversion = $_[3];

    print($appname, $appownerid, $appsecret, $appversion);

    if (!$appname || !$appownerid || !$appsecret || !$appversion) {
        print("\n Error: Application is not set up correctly.");
        exit(0);
    };

    $name = $appname;
    $ownerid = $appownerid;
    $version = $appversion;
}

sub Init {
    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=init&name=${name}&ownerid=${ownerid}&ver=${version}";
    $response = Req($url);

    if ($response->decoded_content =~ "BXTAuth_Invalid") {
        print("Error: Application not found");
        exit(0);
    }

    my $json = decode_json($response->content);

    if ($json->{'success'}) {

        $Initialized = 1;
        $sessionid = $json->{'sessionid'};
        Load_AppInfo(encode_json($json->{'appinfo'}));
    } elsif (($json->{'message'} // '') eq "invalidver") {
        print("Error: Invalid version");
        exit(0);
    } else {
        print("Error: " . $json->{'message'});
        exit(0);
    }
}

sub Upgrade {
    $Username = $_[0];
    $Key = $_[1];

    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=upgrade&name=${name}&ownerid=${ownerid}&sessionid=${sessionid}&key=${Key}&username=${Username}";
    $response = Req($url);
    my $json = decode_json($response->content);

    if ($json->{'success'}) {
        print("Successfully upgraded!");
        exit(0);
    } else {
        print("Error: " . $json->{'message'});
        exit(0);
    }
}

sub Login {
    $Username = $_[0];
    $Password = $_[1];

    $hwid = GetHwid();

    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=login&name=${name}&ownerid=${ownerid}&sessionid=${sessionid}&username=${Username}&pass=${Password}&hwid=${hwid}";
    $response = Req($url);
    my $json = decode_json($response->content);

    if ($json->{'success'}) {
        Load_UserData(encode_json($json->{'info'}));
    } else {
        print("\nError: " . $json->{'message'});
        exit(0);
    }
}

sub Register {
    $Username = $_[0];
    $Password = $_[1];
    $Key = $_[2];

    $hwid = GetHwid();

    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=register&name=${name}&ownerid=${ownerid}&sessionid=${sessionid}&username=${Username}&pass=${Password}&key=${Key}&hwid=${hwid}";
    $response = Req($url);
    my $json = decode_json($response->content);

    if ($json->{'success'}) {
        Load_UserData(encode_json($json->{'info'}));
    } else {
        print("\nError: " . $json->{'message'});
        exit(0);
    }
}

sub License {
    $key = $_[0];

    $hwid = GetHwid();

    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=license&name=${name}&ownerid=${ownerid}&sessionid=${sessionid}&key=${key}&hwid=${hwid}";
    $response = Req($url);
    my $json = decode_json($response->content);

    if ($json->{'success'}) {
        Load_UserData(encode_json($json->{'info'}));
    } else {
        print("\nError: " . $json->{'message'});
        exit(0);
    }
}

sub Var {
    $varid = $_[0];

    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=var&name=${name}&ownerid=${ownerid}&sessionid=${sessionid}&varid=${varid}";
    $response = Req($url);
    my $json = decode_json($response->content);

    if ($json->{'success'}) {
        return $json->{'message'};
    } else {
        return "";
    }
}

sub Setvar {
    $varid = $_[0];
    $data = $_[1];

    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=setvar&name=${name}&ownerid=${ownerid}&sessionid=${sessionid}&var=${varid}&data=${data}";
    $response = Req($url);
    my $json = decode_json($response->content);

    if ($json->{'success'}) {
        return true;
    } else {
        return false;
    }
}

sub Getvar {
    $varid = $_[0];

    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=getvar&name=${name}&ownerid=${ownerid}&sessionid=${sessionid}&var=${varid}";
    $response = Req($url);
    my $json = decode_json($response->content);

    if ($json->{'success'}) {
        return $json->{'message'};
    } else {
        return "";
    }
}

sub FetchOnline {
    $hwid = GetHwid();

    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=fetchOnline&name=${name}&ownerid=${ownerid}&sessionid=${sessionid}";
    $response = Req($url);
    my $json = decode_json($response->content);

    if ($json->{'success'}) {
        return $json->{'users'};
    } else {
        return "";
    }
}

sub Check {
    $hwid = GetHwid();

    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=check&name=${name}&ownerid=${ownerid}&sessionid=${sessionid}&hwid=${hwid}";
    $response = Req($url);
    my $json = decode_json($response->content);

    if ($json->{'success'}) {
        return 1;
    } else {
        return 0;
    }
}

sub CheckBlacklist {
    $hwid = GetHwid();

    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=checkblacklist&name=${name}&ownerid=${ownerid}&sessionid=${sessionid}&hwid=${hwid}";
    $response = Req($url);
    my $json = decode_json($response->content);

    if ($json->{'success'}) {
        return 1;
    } else {
        return 0;
    }
}

sub Webhook {
    $webid = $_[0];
    $params = $_[1];

    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=webhook&name=${name}&ownerid=${ownerid}&sessionid=${sessionid}&webid=${webid}&params=${params}";
    $response = Req($url);
    my $json = decode_json($response->content);

    if ($json->{'success'}) {
        return $json->{'message'};
    } else {
        return "";
    }
}

sub Log {
    $message = uri_escape($_[0] // '');
    $PcUser = uri_escape(Win32::LoginName || "UNKNOWN");
    $hwid = uri_escape(GetHwid());

    my $url = "https://bxthub.com/bxt-auth/api/1.2/?type=log&name=${name}&ownerid=${ownerid}&sessionid=${sessionid}&hwid=${hwid}&pcuser=${PcUser}&message=${message}";
    $response = Req($url);
    return 1;
}

sub Load_UserData {
    $EncodedJson = $_[0];
    my $json = decode_json($EncodedJson);

    $user_data{'username'} = $json->{'username'};
    $user_data{'ip'} = $json->{'ip'};
    $user_data{'hwid'} = $json->{'hwid'};
    $user_data{'createdate'} = $json->{'createdate'};
    $user_data{'lastlogin'} = $json->{'lastlogin'};

    $user_data_Subscriptions{'raw'} = encode_json($json->{'subscriptions'} || []);
}

sub Load_AppInfo {
    $EncodedJson = $_[0];
    my $json = decode_json($EncodedJson);

    $AppInfo{'numUsers'} = $json->{'numUsers'};
    $AppInfo{'numOnlineUsers'} = $json->{'numOnlineUsers'};
    $AppInfo{'numKeys'} = $json->{'numKeys'};
    $AppInfo{'version'} = $json->{'version'};
    $AppInfo{'customerPanelLink'} = $json->{'customerPanelLink'};
}

my $CF_RESOLVED_IP = "";
my @CF_RESOLVED_IPS = ();

sub ResolveCloudflareDns {
    my ($host) = @_;
    return ($CF_RESOLVED_IP) if $CF_RESOLVED_IP ne "";
    return @CF_RESOLVED_IPS if @CF_RESOLVED_IPS;
    my $doh_ua = LWP::UserAgent->new(timeout => 5);
    for my $dns_ip ("1.1.1.1", "1.0.0.1") {
        my $res = $doh_ua->get(
            "https://${dns_ip}/dns-query?name=${host}&type=A",
            "Accept" => "application/dns-json"
        );
        if ($res->is_success) {
            my $data = eval { decode_json($res->decoded_content) };
            if ($data && ref($data->{'Answer'}) eq 'ARRAY') {
                my @ips;
                for my $ans (@{$data->{'Answer'}}) {
                    if (($ans->{'type'} // 0) == 1 && $ans->{'data'}) {
                        push @ips, $ans->{'data'};
                    }
                }
                if (@ips) {
                    @CF_RESOLVED_IPS = @ips;
                    return @CF_RESOLVED_IPS;
                }
            }
        }
    }
    return ();
}

sub Req {
    my $url = $_[0];
    my $host = "bxthub.com";
    if ($url =~ m{^https?://([^/]+)}) {
        $host = $1;
    }
    # Resolve via Cloudflare DNS (1.1.1.1 / 1.0.0.1) and try all IPv4 A records with TLS SNI
    my @targets = ResolveCloudflareDns($host);
    push @targets, $host;

    my $last_response;
    for my $target (@targets) {
        my $req_url = $url;
        if ($target ne $host) {
            $req_url =~ s{^(https?://)\Q$host\E}{$1$target};
        }
        my $header = [
            'Host'           => $host,
            'Content-Type'   => 'application/x-www-form-urlencoded',
            'Content-Length' => '0',
            'User-Agent'     => 'BXTAuth'
        ];
        my $r = HTTP::Request->new('POST', $req_url, $header, '');
        $ua = LWP::UserAgent->new(
            timeout  => 8,
            ssl_opts => {
                SSL_hostname      => $host,
                SSL_verifycn_name => $host,
                verify_hostname   => 1,
            }
        );
        $last_response = $ua->request($r);
        if ($last_response->is_success) {
            $CF_RESOLVED_IP = $target if $target ne $host;
            $response = $last_response;
            return $response;
        }
    }
    $response = $last_response;
    return $response;
}

sub UnixToDate {
    $unix = $_[0];
    $time = localtime($unix)->strftime('%F %T');
    return $time;
}

sub GetHwid {
    if ($^O eq 'MSWin32') {
        my $out = `wmic useraccount where name='%username%' get sid /value 2>nul`;
        if ($out && $out =~ /SID=([^\r\n\s]+)/) {
            return $1;
        }
        my $ps = `powershell -NoProfile -Command "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value" 2>nul`;
        $ps =~ s/^\s+|\s+$//g if defined $ps;
        return $ps if $ps;
    }
    return "UNKNOWN-HWID";
}

sub ClearConsole {
    system("cls");
}

return 1;