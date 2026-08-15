namespace M0LTE.Il2p.Tests;

/// <summary>
/// Chase decoding: when a Reed-Solomon block fails both errors-only decoding and the
/// erasure ladder, the least-confident individual bits are flipped in combination and each
/// flipped word is retried. This is the rescue for scattered single-bit damage the byte
/// erasure ladder cannot cover, and the only rescue the 2-parity header has at all. It
/// engages only on the per-bit confidence path (8 entries per wire byte); the per-byte
/// path keeps its erasure-only behaviour. These tests drive the codec surface and the
/// deframer's bit-confidence plumbing end to end.
/// </summary>
public class Il2pChaseTests
{
    private static byte[] TestFrame()
    {
        // A Type 0 frame with a payload comfortably inside one 16-parity block.
        var ax25 = new byte[80];
        new Random(42).NextBytes(ax25);
        ax25[0] = 0x8E; // keep the lead byte a plausible address character either way
        return ax25;
    }

    private static float[] BitConfidence(int wireLength)
    {
        var confidence = new float[wireLength * 8];
        Array.Fill(confidence, 1f);
        return confidence;
    }

    /// <summary>Flips wire bit <paramref name="bit"/> (0 = MSB, the first transmitted) of
    /// wire byte <paramref name="position"/> and flags it weak.</summary>
    private static void DamageBit(byte[] wire, float[] bitConfidence, int position, int bit,
        float flag = 0.1f)
    {
        wire[position] ^= (byte)(0x80 >> bit);
        bitConfidence[(position * 8) + bit] = flag;
    }

    [Fact]
    public void Header_Chase_Recovers_A_Two_Byte_Damaged_Header()
    {
        // Two damaged header bytes are one beyond the 2-parity code's errors-only budget,
        // and the header ladder is deliberately empty - before chase, this frame was
        // unreadable however perfect its payload.
        byte[] ax25 = TestFrame();
        byte[] wire = Il2pCodec.Encode(ax25, appendCrc: true);
        float[] confidence = BitConfidence(wire.Length);
        DamageBit(wire, confidence, position: 3, bit: 2);
        DamageBit(wire, confidence, position: 9, bit: 5);

        Il2pCodec.TryDecode(wire, hasTrailingCrc: true, out _, out _)
            .Should().BeFalse("two damaged header bytes exceed the errors-only budget");

        Il2pCodec.TryDecode(wire, hasTrailingCrc: true, confidence, out byte[] decoded, out var info)
            .Should().BeTrue("both damaged bits rank weakest and their flips restore the exact codeword");
        decoded.Should().Equal(ax25);
        info.CrcValid.Should().BeTrue();
        info.ChasedBits.Should().Be(2);
        info.CorrectedSymbols.Should().Be(0, "the flips repaired the header outright; RS corrected nothing");
        info.ErasedSymbols.Should().Be(0);
    }

    [Fact]
    public void Header_Chase_Sizes_The_Collection_Too()
    {
        // TryDecodeHeader is what a streaming receiver sizes its collection with; a chased
        // header must decode there as well or the frame is never collected at all.
        byte[] ax25 = TestFrame();
        byte[] wire = Il2pCodec.Encode(ax25, appendCrc: true);
        float[] confidence = BitConfidence(wire.Length);
        DamageBit(wire, confidence, position: 2, bit: 6);
        DamageBit(wire, confidence, position: 11, bit: 1);

        Il2pCodec.TryDecodeHeader(
                wire.AsSpan(0, Il2pCodec.HeaderWireLength),
                confidence.AsSpan(0, Il2pCodec.HeaderWireLength * 8),
                out _, out int payloadByteCount, out _, out _)
            .Should().BeTrue();
        payloadByteCount.Should().Be(ax25.Length, "the chased header sizes the payload correctly");
    }

    [Fact]
    public void Header_Chase_Demands_The_Exact_Codeword()
    {
        // Three damaged header bits with only two flagged: no combination of weak bits
        // restores the exact codeword, and chase must fail rather than accept a candidate
        // that still needs a located error - one random word in 17 sits within a byte of a
        // codeword, so allowing corrections on top of flips would hallucinate headers. The
        // unflagged bit sits late in the header so the tied-confidence chase candidates
        // (taken in index order) cannot accidentally cover it.
        byte[] ax25 = TestFrame();
        byte[] wire = Il2pCodec.Encode(ax25, appendCrc: true);
        float[] confidence = BitConfidence(wire.Length);
        DamageBit(wire, confidence, position: 3, bit: 2);
        DamageBit(wire, confidence, position: 9, bit: 5);
        wire[12] ^= 0x04; // unflagged: full confidence, invisible to chase

        Il2pCodec.TryDecode(wire, hasTrailingCrc: true, confidence, out _, out _)
            .Should().BeFalse("the unflagged third error leaves every candidate short of a codeword");
    }

    [Fact]
    public void Payload_Chase_Reads_Scattered_Bit_Errors_Beyond_The_Erasure_Ladder()
    {
        // The pattern erasures cannot cover: ten single-bit errors scattered across ten
        // bytes, only three of them flagged. Every ladder rung fails - the wide rungs
        // cannot tolerate seven unflagged errors within their caps, and the narrow rungs
        // leave more damage than they may locate. Chase flips the three flagged bits
        // (repairing those bytes outright) and Reed-Solomon corrects the remaining seven
        // within its located-error cap, two parity symbols still in reserve.
        byte[] ax25 = TestFrame();
        byte[] wire = Il2pCodec.Encode(ax25, appendCrc: true);
        float[] bitConfidence = BitConfidence(wire.Length);
        var byteConfidence = new float[wire.Length];
        Array.Fill(byteConfidence, 1f);

        for (int i = 0; i < 3; i++)
        {
            int position = Il2pCodec.HeaderWireLength + 20 + (i * 3);
            DamageBit(wire, bitConfidence, position, bit: 1 + i);
            byteConfidence[position] = 0.1f;
        }

        var random = new Random(17);
        for (int i = 0; i < 7; i++)
        {
            // Unflagged, one bit each, away from the block's first bytes so the ladder's
            // tied-confidence erasure picks (index order) cannot cover them by accident.
            int position = Il2pCodec.HeaderWireLength + 40 + (i * 4);
            wire[position] ^= (byte)(0x80 >> random.Next(8));
        }

        Il2pCodec.TryDecode(wire, hasTrailingCrc: true, out _, out _)
            .Should().BeFalse("ten errors exceed the errors-only budget");
        Il2pCodec.TryDecode(wire, hasTrailingCrc: true, byteConfidence, out _, out _)
            .Should().BeFalse("no erasure rung covers three flagged plus seven unflagged errors");

        Il2pCodec.TryDecode(wire, hasTrailingCrc: true, bitConfidence, out byte[] decoded, out var info)
            .Should().BeTrue("three flips plus seven located errors read the block with parity in reserve");
        decoded.Should().Equal(ax25);
        info.CrcValid.Should().BeTrue();
        info.ChasedBits.Should().Be(3);
        info.CorrectedSymbols.Should().Be(7, "RS corrected the seven unflagged bytes; the flips fixed the rest");
        info.ErasedSymbols.Should().Be(0, "chase engaged only after every erasure rung failed");
    }

    [Fact]
    public void Payload_Chase_Keeps_Parity_In_Reserve()
    {
        // Three flagged plus eight unflagged errors: the flips cover the flagged three but
        // eight located errors would spend the whole parity budget, leaving no residual
        // syndromes to check the attempt against - the interpolation hazard the erasure
        // ladder's rungs are shaped around. Chase must refuse rather than deliver.
        byte[] ax25 = TestFrame();
        byte[] wire = Il2pCodec.Encode(ax25, appendCrc: true);
        float[] bitConfidence = BitConfidence(wire.Length);

        for (int i = 0; i < 3; i++)
        {
            DamageBit(wire, bitConfidence, Il2pCodec.HeaderWireLength + 20 + (i * 3), bit: 1 + i);
        }

        var random = new Random(19);
        for (int i = 0; i < 8; i++)
        {
            wire[Il2pCodec.HeaderWireLength + 40 + (i * 4)] ^= (byte)(0x80 >> random.Next(8));
        }

        Il2pCodec.TryDecode(wire, hasTrailingCrc: true, bitConfidence, out _, out _)
            .Should().BeFalse("eight located errors on top of the flips would leave nothing in reserve");
    }

    [Fact]
    public void A_Misaligned_Confidence_Span_Fails_The_Decode()
    {
        // Neither one-per-byte nor one-per-bit: the caller's error, refused rather than
        // silently misaligned against the wire.
        byte[] wire = Il2pCodec.Encode(TestFrame(), appendCrc: true);
        var confidence = new float[wire.Length + 1];
        Array.Fill(confidence, 1f);

        Il2pCodec.TryDecode(wire, hasTrailingCrc: true, confidence, out _, out _)
            .Should().BeFalse();
    }

    [Fact]
    public void The_Deframer_Chases_A_Damaged_Header_End_To_End()
    {
        // Through the bit stream: a frame whose header takes two bit hits is collected,
        // decoded and CRC-verified when those bits arrive with low confidence, and is
        // silently lost when the same bits arrive hard - the before/after of the header's
        // only rescue.
        byte[] ax25 = TestFrame();
        byte[] wire = Il2pCodec.Encode(ax25, appendCrc: true);
        var damaged = (byte[])wire.Clone();
        float[] bitConfidence = BitConfidence(wire.Length);
        DamageBit(damaged, bitConfidence, position: 4, bit: 3);
        DamageBit(damaged, bitConfidence, position: 10, bit: 6);

        List<(byte[] Frame, Il2pDecodeInfo Info)> Run(bool withConfidence)
        {
            var received = new List<(byte[], Il2pDecodeInfo)>();
            var deframer = new Il2pDeframer((frame, info) => received.Add((frame, info)), crcMode: true);
            for (int i = 0; i < 24; i++)
            {
                deframer.PushBit((Il2pCodec.SyncWord >> (23 - i)) & 1);
            }

            for (int i = 0; i < damaged.Length; i++)
            {
                for (int b = 0; b < 8; b++)
                {
                    deframer.PushBit(
                        (damaged[i] >> (7 - b)) & 1,
                        withConfidence ? bitConfidence[(i * 8) + b] : 1f);
                }
            }

            return received;
        }

        Run(withConfidence: false).Should().BeEmpty("a two-byte header hit is fatal to hard decisions");

        var delivered = Run(withConfidence: true);
        delivered.Should().ContainSingle();
        delivered[0].Frame.Should().Equal(ax25);
        delivered[0].Info.CrcValid.Should().BeTrue();
        delivered[0].Info.ChasedBits.Should().Be(2);
    }
}
