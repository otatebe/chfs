hg_return_t ring_list_rpc_node_list(const char *server);
void ring_list_rpc_init(margo_instance_id mid, int timeout);
void ring_list_rpc_set_init_hook(int (*hook)(void));
