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
##!   sequence space and not in the new one. Count (ii)'s discriminator: a
##!   reuse with such a row is a reuse after which the old space continues.
##! - "ambiguous_space_data": a data segment that lies in both spaces (the new
##!   SYN's ISN is within the window of the old space's end, or equals it). It
##!   is not counted as old-space data: the engine parses it in the new space.
##! - "first_data_off_isn": the first data segment a side sends after a SYN that
##!   followed a reuse, when it does not start at that SYN's ISN + 1. A second
##!   reading of (ii), (ii-B): it needs no window, so a new ISN chosen just
##!   below the old space's end does not hide the segment (informational; the
##!   ruling's discriminator is the old-space reading above).
##! - "tunnel_changed": the event, count (ii)'s other part.
##! - "syn": every SYN, with its sequence number and the side's generation, so
##!   that the order of the events can be checked (does connection_reused
##!   precede the SYN's tcp_packet?).
##!
##! The tracker (a model of the discriminator, `desk` until measured): for each
##! side of a five-tuple (the endpoints taken as strings, so the two readings
##! of a reused tuple agree), the ISN of its latest SYN, the end of the
##! sequence space it has sent (maxend), and a generation that grows when a
##! SYN carries a new ISN. connection_reused snapshots each side's maxend and
##! generation. After it, a side that has sent no SYN since is still in the old
##! space; a side that has is in the new space from its ISN + 1, and in the old
##! space within the window of the snapshot's end. The window is 2^20 octets
##! either way. A segment in the old space and not the new one is old-space
##! data. An RST's number is not tracked.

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
	have_end: bool &default=F;
	isn: count &default=0;
	maxend: count &default=0;
	gen: count &default=0;
	reused: bool &default=F;
	ref_end: count &default=0;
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

## 0 for the endpoint that sorts first, 1 for the other.
function side_of(id: conn_id, is_orig: bool): count
	{
	local x = ep(id$orig_h, id$orig_p);
	local y = ep(id$resp_h, id$resp_p);
	local o_first = x < y;
	return (is_orig == o_first) ? 0 : 1;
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

event connection_reused(c: connection)
	{
	local k = canon(c$id);
	reuses[k] = (k in reuses) ? reuses[k] + 1 : 1;
	for ( i in vector(0, 1) )
		{
		local s = side(k, i);
		s$reused = T;
		s$ref_end = s$maxend;
		s$syn_since = F;
		s$data_since = F;
		}
	put(c, "connection_reused", reuses[k], "");
	}

event tcp_packet(c: connection, is_orig: bool, flags: string, seq: count, ack: count, len: count, payload: string)
	{
	if ( "R" in flags )
		return;

	local k = canon(c$id);
	local s = side(k, side_of(c$id, is_orig));
	local syn = "S" in flags;
	local end = (seq + len + (syn ? 1 : 0) + ("F" in flags ? 1 : 0)) % 4294967296;

	if ( len > 0 && s$reused )
		{
		local n = reuses[k];
		local new_sp = F;
		local old_sp = T;
		local off_new = 0.0;
		local off_old = 0.0;
		if ( s$syn_since )
			{
			off_new = sdist(seq, (s$isn + 1) % 4294967296);
			off_old = sdist(seq, s$ref_end);
			new_sp = off_new >= 0.0 && off_new < window;
			old_sp = dabs(off_old) < window;
			if ( ! s$data_since )
				{
				s$data_since = T;
				if ( off_new != 0.0 )
					put(c, "first_data_off_isn", n, fmt("seq=%d len=%d off_new=%.0f off_old=%.0f", seq, len, off_new, off_old));
				}
			}
		local what = fmt("seq=%d len=%d from_orig=%s off_new=%.0f off_old=%.0f syn_since=%s", seq, len, is_orig, off_new, off_old, s$syn_since);
		if ( old_sp && ! new_sp )
			put(c, "old_space_data", n, what);
		else if ( old_sp && new_sp )
			put(c, "ambiguous_space_data", n, what);
		}

	if ( syn )
		{
		if ( ! s$have_isn || seq != s$isn )
			{
			s$gen += 1;
			s$isn = seq;
			s$have_isn = T;
			s$maxend = end;
			s$have_end = T;
			}
		else if ( ! s$have_end || sdist(end, s$maxend) > 0.0 )
			{
			s$maxend = end;
			s$have_end = T;
			}
		if ( s$reused )
			{
			s$syn_since = T;
			s$data_since = F;
			}
		put(c, "syn", (k in reuses) ? reuses[k] : 0, fmt("seq=%d gen=%d from_orig=%s", seq, s$gen, is_orig));
		}
	else if ( ! s$have_end || sdist(end, s$maxend) > 0.0 )
		{
		s$maxend = end;
		s$have_end = T;
		}
	}
