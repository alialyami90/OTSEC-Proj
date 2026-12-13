##! P4-4-C13-08 (D4): prints the script-level names of the pinned image's
##! connection key, and the fields of conn_id's ctx, with no input. It
##! reads only, and names no port, address or capture.

event zeek_init()
	{
	local g = global_ids();
	for ( n, i in g )
		if ( /[Cc]onn_?[Kk]ey/ in n )
			print fmt("%s: %s = %s", n, i$type_name, i?$value ? cat(i$value) : "-");
	print fmt("conn_id_ctx fields: %s", record_fields("conn_id_ctx"));
	}
