##! The byte-equal test's second control (D6's B1 on #849): a script that
##! does not parse, so the engine fails on every capture. bytes.sh fails
##! unless compare.py refuses it as a control that failed.

event zeek_init()
	{
	this is not a Zeek statement
	}
