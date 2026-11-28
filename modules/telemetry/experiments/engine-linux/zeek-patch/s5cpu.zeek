##! HR25-S5 (D4): S5's metric, read inside the container by the zeek -r
##! process itself (row s5-metric of tests/integration/gt_pcap/
##! resync-conditions.tsv). At zeek_done, at the lowest priority, it writes
##! its user and system CPU seconds to otsec_s5_cpu.log in its working
##! directory: get_proc_stats() is getrusage(RUSAGE_SELF), every thread of
##! the process. Zeek raises zeek_done after every session has been drained,
##! so every analyzer's work is in it; the log manager's final flush after it
##! is not. It also loads misc/loaded-scripts, whose loaded_scripts.log is the
##! proof that the shipped script was loaded. Loaded by run.sh's hr25-s5 mode
##! only, on every timed run alike; never by the sensor's script.

@load misc/loaded-scripts

event zeek_done() &priority=-1000000
	{
	local s = get_proc_stats();
	local f = open("otsec_s5_cpu.log");
	print f, fmt("%.6f %.6f", interval_to_double(s$user_time), interval_to_double(s$system_time));
	close(f);
	}
