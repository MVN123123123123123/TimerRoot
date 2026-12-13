Here lies the old research i did, to be the successor of TimerRoot.

failed attempts. prob.

cve-2026-53361: almost there, just almost. til there's a real blocker. litterally, one step away from heaven.

detailed: 53361 is blocked at the order-2 free. Step 9 of the 53361 chain cannot run on the phone, the SLUB free pointer at object offset 96 overwrites the freed pipe's head/tail, so pipe_resize_ring() always refuses (nr_slots < occupancy), and free_pipe_info() needs files == 1, which the freed pipe can never reach. There is no second kfree(pipe->bufs) path left.