##! The byte-equal test's control (P4-4-SB-S1, D1's addition): loaded with
##! stream.zeek, it drops the first conn.log record of each run, so the
##! counted conn.log differs. bytes.sh fails unless compare.py fails on it.

global dropped = F;

hook Log::log_stream_policy(rec: any, id: Log::ID)
	{
	if ( id == Conn::LOG && ! dropped )
		{
		dropped = T;
		break;
		}
	}
