use strict;
use warnings;

use Test::More;

use Crypt::OpenPGP::Buffer;
use Crypt::OpenPGP::Signature::SubPacket;

subtest 'SubPacket 100 (unknown)' => sub {
    my $type    = 100;
    my $payload = "\x00\xffunknown\x00subpacket";

    ok !exists $Crypt::OpenPGP::Signature::SubPacket::SUBPACKET_TYPES{$type},
        'test type is not registered';

    test( $type, $payload, $payload );
};

subtest 'SubPacket 29 (Reason for revocation)' => sub {
    # 1-byte code followed by human-readable reason.
    # https://datatracker.ietf.org/doc/html/rfc9580#reason-for-revocation
    my $code    = 2;
    my $reason  = 'Key material has been compromised';
    my $type    = 29;
    my $payload = pack( 'C', $code ) . $reason;

    test( $type, $payload, { code => $code, reason => $reason } );
};

sub test {
    my ( $type, $payload, $expected ) = @_;

    # Test both values of the critical bit.
    for my $critical (0, 0x80) {
        subtest "critical $critical" => sub {
            my $tag  = $type | $critical;
            my $wire = pack( 'C', $tag ) . $payload;

            my $buf = Crypt::OpenPGP::Buffer->new_with_init($wire);
            my $sp  = Crypt::OpenPGP::Signature::SubPacket->parse($buf);

            is $sp->{type}, $type, 'parse retains the type';
            is $sp->{critical}, $critical, 'parse retains the critical bit';
            is_deeply $sp->{data}, $expected, 'parse retains the expected payload';
            is $sp->save, $wire, 'save reproduces the original bytes';
        };
    }
}

done_testing;

