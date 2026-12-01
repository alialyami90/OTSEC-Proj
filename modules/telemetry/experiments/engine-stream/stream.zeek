##! P4-4-SB-S1 (D4; D4-140 item 1.5): the engine's live output, one ordered
##! stream of JSON lines on Zeek's standard output, which the sensor's agent
##! reads (C13 0.2 CH-34). It is loaded after the counted set (probe.zeek,
##! zeek-patch/viol.zeek and, on C2A, zeek-patch/resync.zeek) and changes
##! nothing they log: it only reads. bytes.sh's test shows the counted logs
##! byte-equal with and without it. Lines, in the order the engine makes
##! them:
##! - "start": a connection's first frame (new_connection), with its uid, its
##!   five-tuple, the first frame's time and the VLAN Zeek recorded;
##! - "log": every record written to any log stream, as Log::write passes it,
##!   with the stream's ID and path. "rec" holds the record's loggable (&log)
##!   fields only, to_json(rec, T), nested as the record is (a conn_id is an
##!   object, a port is {"port":N,"proto":P}, an interval is Zeek's text form
##!   such as "8.0 msecs 0.135422 usecs"); the log writer flattens them and
##!   writes an interval in seconds;
##! - "done": zeek_done, the marker of a clean end.
##! It names no port, address or capture, and writes no file.

module OtsecStream;

export {
	type Start: record {
		kind: string;
		ts: time;
		uid: string;
		id: conn_id;
		vlan: int &optional;
		inner_vlan: int &optional;
	};

	type Done: record {
		kind: string;
		ts: time;
	};
}

global out: file;

event zeek_init() &priority=1000
	{
	out = open("/dev/stdout");
	# Line buffered: each line reaches the reader when it is made.
	set_buf(out, F);
	}

event new_connection(c: connection) &priority=-1000
	{
	local s = Start($kind="start", $ts=c$start_time, $uid=c$uid, $id=c$id);
	if ( c?$vlan )
		s$vlan = c$vlan;
	if ( c?$inner_vlan )
		s$inner_vlan = c$inner_vlan;
	print out, to_json(s);
	}

# Last of the stream policy hooks, so a record another hook drops is not
# streamed either.
hook Log::log_stream_policy(rec: any, id: Log::ID) &priority=-1000
	{
	local path = "";
	if ( id in Log::active_streams && Log::active_streams[id]?$path )
		path = Log::active_streams[id]$path;
	print out, fmt("{\"kind\":\"log\",\"stream\":%s,\"path\":%s,\"rec\":%s}", to_json(cat(id)), to_json(path), to_json(rec, T));
	}

event zeek_done() &priority=-1000
	{
	print out, to_json(Done($kind="done", $ts=network_time()));
	}
