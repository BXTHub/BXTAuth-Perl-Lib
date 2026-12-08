use ExtUtils::MakeMaker;
WriteMakefile(
    NAME         => 'BXTAuth',
    VERSION      => '1.2.0',
    ABSTRACT     => 'BXTAuth Perl Library with Cloudflare DNS (1.1.1.1 / 1.0.0.1)',
    PREREQ_PM    => {
        'LWP::UserAgent' => 0,
        'JSON::PP'       => 0,
        'URI::Escape'    => 0,
    },
);