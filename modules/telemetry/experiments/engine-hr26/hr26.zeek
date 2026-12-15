##! HR-26's measurement script (D4, P4-4-L8; D4-154 item 8.3): the counts that
##! D1's ruling 7674853861 on #930 adopts, read from the engine's own events,
##! and one tracker for the discriminator of count (ii). It changes no
##! analyzer and no registration, names no port and no address, and writes one
##! log of its own, hr26.log. It logs lengths and sequence arithmetic, never a
##! payload octet. A measurement script: the sensor does not load it.
##!
##! Rows (kind):
##! - "rexmit_inconsistency": count (i). The event of the TCP reassembler
##!   (rexmit_inconsistency), at whatever tcp_max_old_segments the run sets;
##!   the detail holds the two copies' lengths.
##! - "connection_reused": the event, raised on the OLD connection. Its n is
##!   this reuse's number on the five-tuple.
##! - "old_space_data": a data segment, after reuse n, that lies in the old
##!   sequence space and not in the new one, by C13 0.8's rule (section 6; the
##!   rule's `ref_end` and its refinement). Count (ii)'s discriminator: a reuse
##!   with such a row is a reuse after which the old space continues.
##! - "ambiguous_space_data": a data segment that lies in both spaces (the new
##!   SYN's ISN is within the window of the old space's end, or equals it). It
##!   is not counted as old-space data: the engine parses it in the new space.
##! - "old_space_data_unrefined", "ambiguous_space_data_unrefined": the same
##!   two readings without (ii)'s refinement (this script's rule with the
##!   refinement removed, not a run of any earlier model): a side
##!   with no SYN since the reuse is in the old space for ALL its data, not
##!   only for data within the window of its `ref_end`. A control: it reads the
##!   honest lost-SYN-ACK reconnect as an attack.
##! - "old_space_data_reset", "ambiguous_space_data_reset": the same two
##!   readings without the `ref_end` rule: at a reuse, a side that sent nothing
##!   on the connection being closed has its `ref_end` cleared (no old space,
##!   nothing counted) instead of keeping the earlier one. A control: it reads
##!   0 on a second reuse where the device sent nothing on the connection the
##!   first reuse opened.
##! - "old_space_data_synless", "ambiguous_space_data_synless": the same two
##!   readings with the refinement taken the other way (J-31's control, "a
##!   SYN-less side is never in the old space"): a side with no SYN since the
##!   reuse is not in the old space at all, whatever its data, so only a side
##!   that sent a SYN since can send old-space data. A control: it reads 0 on
##!   a SYN-less side's data within the window of its `ref_end`, which the rule
##!   counts (hr26-reconnect-synless-side is built for it). Its ambiguous rows
##!   equal the rule's, since a segment in the new space belongs to a side
##!   with a SYN since.
##! - "first_data_off_isn": the first data segment a side sends after a SYN that
##!   followed a reuse, when it does not start at that SYN's ISN + 1. A second
##!   reading of (ii), (ii-B): it needs no window, so a new ISN chosen just
##!   below the old space's end does not hide the segment (informational; the
##!   ruling's discriminator is the old-space reading above).
##! - "tunnel_changed": the event, count (ii)'s other part.
##! - "syn": every SYN, with its raw sequence number and the side's generation,
##!   so that the order of the events can be checked (does connection_reused
##!   precede the SYN's new_packet?).
##!
##! The tracker (a model of C13 0.8 section 6's rule, `desk` as a rule; its
##! readings are measured): for each side of a five-tuple (the endpoints taken
##! as strings, so the two readings of a reused tuple agree), the ISN of its
##! latest SYN, the end of the sequence space it has sent on the connection
##! since the last reuse (cur_end; a SYN's end is its ISN + 1, and a SYN with a
##! new ISN restarts it), and a generation that grows when a SYN carries a new
##! ISN. connection_reused snapshots each side's `ref_end`, the end of the old
##! space: a side that sent something on the connection being closed takes
##! cur_end; a side that sent nothing KEEPS its earlier `ref_end`; a side with
##! no `ref_end` at all has no old space and counts nothing. The window is 2^20
##! octets either way. After a reuse a side is in the old space only for data
##! within the window of its `ref_end` (a side with no SYN since, too: the
##! refinement), and in the new space from its latest SYN's ISN + 1. A segment
##! in the old space and not the new one is old-space data. An RST's number is
##! not tracked.

module Hr26;

export {
	redef enum Log::ID += { LOG };

	type Info: record {
		ts: time &log;
		uid: string &log;
		kind: string &log;
		orig_h: addr &log;
		orig_p: port &log;
		resp_h: addr &log;
		resp_p: port &log;
		n: count &log &optional;
		detail: string &log &optional;
	};

	## The window of a sequence space, in octets, either side of a mark.
	const window = 1048576.0 &redef;
}

type Side: record {
	have_isn: bool &default=F;
	isn: count &default=0;
	gen: count &default=0;
	# Sent anything (a non-RST segment) since the last reuse, and the end of
	# what it sent in that time.
	sent: bool &default=F;
	cur_end: count &default=0;
	reused: bool &default=F;
	# The end of the old space, with the rule (ref_end kept by a side that
	# sent nothing), and in the control that clears it (ref_end_r).
	have_ref: bool &default=F;
	ref_end: count &default=0;
	have_ref_r: bool &default=F;
	ref_end_r: count &default=0;
	syn_since: bool &default=F;
	data_since: bool &default=F;
};

global sides: table[string] of Side;
global reuses: table[string] of count;

function ep(a: addr, p: port): string
	{
	return fmt("%s:%d", a, port_to_count(p));
	}

function canon(id: conn_id): string
	{
	local x = ep(id$orig_h, id$orig_p);
	local y = ep(id$resp_h, id$resp_p);
	return x < y ? x + "|" + y : y + "|" + x;
	}

## a - b modulo 2^32, as a signed distance in [-2^31, 2^31).
function sdist(a: count, b: count): double
	{
	local d = count_to_double(a) - count_to_double(b);
	if ( d >= 2147483648.0 )
		d -= 4294967296.0;
	else if ( d < -2147483648.0 )
		d += 4294967296.0;
	return d;
	}

function dabs(d: double): double
	{
	return d < 0.0 ? -d : d;
	}

function put(c: connection, kind: string, n: count, detail: string)
	{
	Log::write(LOG, Info($ts=network_time(), $uid=c$uid, $kind=kind, $orig_h=c$id$orig_h, $orig_p=c$id$orig_p,
	    $resp_h=c$id$resp_h, $resp_p=c$id$resp_p, $n=n, $detail=detail));
	}

function side(k: string, i: count): Side
	{
	local sk = fmt("%s#%d", k, i);
	if ( sk !in sides )
		sides[sk] = Side();
	return sides[sk];
	}

event zeek_init()
	{
	Log::create_stream(LOG, [$columns=Info, $path="hr26"]);
	}

event rexmit_inconsistency(c: connection, t1: string, t2: string, tcp_flags: string)
	{
	put(c, "rexmit_inconsistency", 0, fmt("flags=%s len1=%d len2=%d", tcp_flags, |t1|, |t2|));
	}

event tunnel_changed(c: connection, e: EncapsulatingConnVector)
	{
	put(c, "tunnel_changed", 0, fmt("depth=%d", |e|));
	}

## Is a segment at seq within the window of an old space's end?
function in_window(ref: count, seq: count): bool
	{
	return dabs(sdist(seq, ref)) < window;
	}

## A side's offset from its old end, for the detail of a row.
function off_of(have: bool, ref: count, seq: count): string
	{
	return have ? fmt("%.0f", sdist(seq, ref)) : "none";
	}

## One reading of a data segment: in the old space and not the new one is
## old-space data; in both is ambiguous. suffix names the reading ("" is the
## rule's, "_unrefined", "_reset" and "_synless" its three controls).
function classify(c: connection, n: count, suffix: string, old_sp: bool, new_sp: bool, what: string)
	{
	if ( old_sp && ! new_sp )
		put(c, "old_space_data" + suffix, n, what);
	else if ( old_sp && new_sp )
		put(c, "ambiguous_space_data" + suffix, n, what);
	}

event connection_reused(c: connection)
	{
	local k = canon(c$id);
	reuses[k] = (k in reuses) ? reuses[k] + 1 : 1;
	for ( i in vector(0, 1) )
		{
		local s = side(k, i);
		s$reused = T;
		if ( s$sent )
			{
			# What it sent on the connection being closed is its old space.
			s$ref_end = s$cur_end;
			s$have_ref = T;
			s$ref_end_r = s$cur_end;
			s$have_ref_r = T;
			}
		else
			{
			# It sent nothing on the closed connection: the rule keeps
			# the ref_end it holds (none at all: no old space); the control
			# clears it.
			s$have_ref_r = F;
			}
		s$sent = F;
		s$syn_since = F;
		s$data_since = F;
		}
	put(c, "connection_reused", reuses[k], "");
	}

## The tracker reads new_packet, not tcp_packet: tcp_packet's seq is relative
## to the connection's own ISN (measured: 18446744073709545617, which is 2^64
## less 5999, on a segment in an old sequence space), so it cannot say which
## space a segment is in. new_packet's p$tcp$seq is the raw number.
event new_packet(c: connection, p: pkt_hdr)
	{
	if ( ! p?$tcp )
		return;

	local x = ep(c$id$orig_h, c$id$orig_p);
	local y = ep(c$id$resp_h, c$id$resp_p);
	local k = x < y ? x + "|" + y : y + "|" + x;
	local src = p?$ip ? p$ip$src : (p?$ip6 ? p$ip6$src : c$id$orig_h);
	local sender = ep(src, p$tcp$sport);
	local is_orig = sender == x;
	local s = side(k, sender == (x < y ? x : y) ? 0 : 1);
	local seq = p$tcp$seq;
	local len = p$tcp$dl;
	local fl = p$tcp$flags;
	# FIN is bit 0, SYN bit 1, RST bit 2 of the TCP flags.
	if ( (fl / 4) % 2 == 1 )
		return;
	local syn = (fl / 2) % 2 == 1;
	local end = (seq + len + (syn ? 1 : 0) + (fl % 2)) % 4294967296;

	if ( len > 0 && s$reused )
		{
		local n = reuses[k];
		local new_sp = F;
		local off_new = 0.0;
		if ( s$syn_since )
			{
			off_new = sdist(seq, (s$isn + 1) % 4294967296);
			new_sp = off_new >= 0.0 && off_new < window;
			if ( ! s$data_since )
				{
				s$data_since = T;
				if ( off_new != 0.0 )
					put(c, "first_data_off_isn", n, fmt("seq=%d len=%d off_new=%.0f off_old=%s", seq, len, off_new,
					    off_of(s$have_ref, s$ref_end, seq)));
				}
			}
		local near_k = s$have_ref && in_window(s$ref_end, seq);
		local near_r = s$have_ref_r && in_window(s$ref_end_r, seq);
		local what = fmt("seq=%d len=%d from_orig=%s off_new=%.0f off_old=%s off_old_reset=%s syn_since=%s", seq, len, is_orig,
		    off_new, off_of(s$have_ref, s$ref_end, seq), off_of(s$have_ref_r, s$ref_end_r, seq), s$syn_since);
		# The rule: the old space is the window of ref_end, for a side with
		# no SYN since the reuse as for the others.
		classify(c, n, "", near_k, new_sp, what);
		# Control 1, without the refinement: a side with no SYN since the
		# reuse is in the old space for all its data.
		classify(c, n, "_unrefined", s$have_ref && ( ! s$syn_since || near_k ), new_sp, what);
		# Control 2, without the ref_end rule: a side that sent nothing on the
		# closed connection has no ref_end.
		classify(c, n, "_reset", near_r, new_sp, what);
		# Control 3, the refinement the other way (J-31): a side with no SYN
		# since the reuse is never in the old space.
		classify(c, n, "_synless", near_k && s$syn_since, new_sp, what);
		}

	if ( syn )
		{
		if ( ! s$have_isn || seq != s$isn )
			{
			s$gen += 1;
			s$isn = seq;
			s$have_isn = T;
			s$cur_end = end;
			s$sent = T;
			}
		else if ( ! s$sent || sdist(end, s$cur_end) > 0.0 )
			{
			s$cur_end = end;
			s$sent = T;
			}
		if ( s$reused )
			{
			s$syn_since = T;
			s$data_since = F;
			}
		put(c, "syn", (k in reuses) ? reuses[k] : 0, fmt("seq=%d gen=%d from_orig=%s", seq, s$gen, is_orig));
		}
	else if ( ! s$sent || sdist(end, s$cur_end) > 0.0 )
		{
		s$cur_end = end;
		s$sent = T;
		}
	}
