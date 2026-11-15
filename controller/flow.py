from policy import Action, DeceptionConfig, DeceptionScopeConfig

# Identifies ADG IP-level policy rules (eth_type=IPv4, ipv4_src=<host>) in FlowRemoved messages.
ADG_IP_POLICY_COOKIE = 0xAD60001
# IP-level policy tiers; ALLOW is the absence of an ADG IP-level rule.
IP_POLICY_PRIORITY = {Action.MIRROR: 120, Action.REDIRECT: 150, Action.DROP: 200}

class FlowInstaller:
    def __init__(self, logger):
        self.logger = logger

    def install_default_flow(self, datapath, match, actions, priority=0):
        """Installs initial or proactive default flows (e.g. priority 0 table-miss or priority 10 ARP broadcast)"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst
        )
        datapath.send_msg(mod)

    def install_policy_flow(self, datapath, match, action, msg_buffer_id, out_port=None):
        """Installs a flow rule based on the trust policy Action"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        priority = 0
        hard_timeout = 0
        idle_timeout = 0
        actions = []

        if action == Action.DROP:
            priority = 200
            hard_timeout = 30
            idle_timeout = 10
            # No actions == drop
        elif action == Action.MIRROR:
            priority = 120
            idle_timeout = 60
            if out_port is not None:
                actions = [parser.OFPActionOutput(out_port)]
        elif action == Action.ALLOW:
            priority = 1
            idle_timeout = 60
            if out_port:
                actions = [parser.OFPActionOutput(out_port)]

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]

        kwargs = {
            'datapath': datapath,
            'priority': priority,
            'match': match,
            'instructions': inst,
            'idle_timeout': idle_timeout,
            'hard_timeout': hard_timeout
        }
        
        if msg_buffer_id != ofproto.OFP_NO_BUFFER:
            kwargs['buffer_id'] = msg_buffer_id

        mod = parser.OFPFlowMod(**kwargs)
        datapath.send_msg(mod)
        self.logger.debug("Installed flow: Priority=%s, Action=%s", priority, action.name)

    def install_ip_policy_flow(self, datapath, ip, action, target_info=None):
        """Makes `action` the active ADG IP-level policy rule for `ip` on `datapath` (ALLOW = no rule).

        The new tier is added before the other tier is removed, so there is no unenforced gap and
        no window with contradictory tiers left behind. Removals are strict (exact
        eth_type+ipv4_src match and ADG priority), so rules installed by anything else -- including
        more specific rules for the same source -- are never touched.
        """
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        prot_ip = target_info.get("protected_ip", DeceptionConfig.PROTECTED_IP) if target_info else DeceptionConfig.PROTECTED_IP
        prot_port = target_info.get("protected_port", DeceptionConfig.PROTECTED_PORT) if target_info else DeceptionConfig.PROTECTED_PORT
        prot_mac = target_info.get("protected_mac", "00:00:00:00:00:01") if target_info else "00:00:00:00:00:01"
        hp_ip = target_info.get("hp_ip", DeceptionConfig.HONEYPOT_IP) if target_info else DeceptionConfig.HONEYPOT_IP
        hp_mac = target_info.get("hp_mac", DeceptionConfig.HONEYPOT_MAC) if target_info else DeceptionConfig.HONEYPOT_MAC
        hp_port = target_info.get("hp_port", DeceptionConfig.HONEYPOT_PORT) if target_info else DeceptionConfig.HONEYPOT_PORT
        hp_out = target_info.get("hp_out_port") if target_info else None
        client_out = target_info.get("client_out_port") if target_info else None

        if action in IP_POLICY_PRIORITY:
            if action == Action.REDIRECT:
                # 1. Forward redirection flow: client -> protected target redirected to honeypot
                match_fwd = parser.OFPMatch(
                    eth_type=0x0800,
                    ip_proto=6,
                    ipv4_src=ip,
                    ipv4_dst=prot_ip,
                    tcp_dst=prot_port
                )
                actions_fwd = [
                    parser.OFPActionSetField(eth_dst=hp_mac),
                    parser.OFPActionSetField(ipv4_dst=hp_ip),
                    parser.OFPActionSetField(tcp_dst=hp_port),
                ]
                if hp_out is not None:
                    actions_fwd.append(parser.OFPActionOutput(hp_out))
                else:
                    actions_fwd.append(parser.OFPActionOutput(ofproto.OFPP_NORMAL))

                inst_fwd = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions_fwd)]
                mod_fwd = parser.OFPFlowMod(
                    datapath=datapath,
                    cookie=ADG_IP_POLICY_COOKIE,
                    priority=IP_POLICY_PRIORITY[Action.REDIRECT],
                    match=match_fwd,
                    instructions=inst_fwd,
                    idle_timeout=60,
                    flags=ofproto.OFPFF_SEND_FLOW_REM
                )
                datapath.send_msg(mod_fwd)

                # Clean up any previous reverse flow for this client before installing active target reverse flow
                match_rev_prev = parser.OFPMatch(
                    eth_type=0x0800,
                    ip_proto=6,
                    ipv4_src=hp_ip,
                    ipv4_dst=ip
                )
                mod_rev_prev_del = parser.OFPFlowMod(
                    datapath=datapath,
                    command=ofproto.OFPFC_DELETE,
                    priority=IP_POLICY_PRIORITY[Action.REDIRECT],
                    out_port=ofproto.OFPP_ANY,
                    out_group=ofproto.OFPG_ANY,
                    match=match_rev_prev
                )
                datapath.send_msg(mod_rev_prev_del)

                # 2. Reverse redirection flow: honeypot -> client rewritten to appear from protected target
                match_rev = parser.OFPMatch(
                    eth_type=0x0800,
                    ip_proto=6,
                    ipv4_src=hp_ip,
                    ipv4_dst=ip,
                    tcp_src=hp_port
                )
                actions_rev = [
                    parser.OFPActionSetField(eth_src=prot_mac),
                    parser.OFPActionSetField(ipv4_src=prot_ip),
                    parser.OFPActionSetField(tcp_src=prot_port),
                ]
                # CRITICAL: Explicit output to client's switch port, NOT OFPP_NORMAL,
                # to prevent OVS MAC learning table from moving production host's MAC to honeypot port.
                if client_out is not None:
                    actions_rev.append(parser.OFPActionOutput(client_out))
                else:
                    actions_rev.append(parser.OFPActionOutput(ofproto.OFPP_NORMAL))

                inst_rev = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions_rev)]
                mod_rev = parser.OFPFlowMod(
                    datapath=datapath,
                    cookie=ADG_IP_POLICY_COOKIE,
                    priority=IP_POLICY_PRIORITY[Action.REDIRECT],
                    match=match_rev,
                    instructions=inst_rev,
                    idle_timeout=60,
                    flags=ofproto.OFPFF_SEND_FLOW_REM
                )
                datapath.send_msg(mod_rev)

            else:
                match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
                actions = []  # DROP: no actions == drop
                if action == Action.MIRROR:
                    actions = [
                        parser.OFPActionOutput(ofproto.OFPP_NORMAL),
                        parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, 128),
                    ]
                inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
                mod = parser.OFPFlowMod(
                    datapath=datapath,
                    cookie=ADG_IP_POLICY_COOKIE,
                    priority=IP_POLICY_PRIORITY[action],
                    match=match,
                    instructions=inst,
                    idle_timeout=60,
                    flags=ofproto.OFPFF_SEND_FLOW_REM
                )
                datapath.send_msg(mod)

        # Strictly clean up other tiers
        for other, priority in IP_POLICY_PRIORITY.items():
            if other != action:
                if other == Action.REDIRECT:
                    # Clean up forward redirect flow
                    match_fwd = parser.OFPMatch(
                        eth_type=0x0800,
                        ip_proto=6,
                        ipv4_src=ip,
                        ipv4_dst=prot_ip,
                        tcp_dst=prot_port
                    )
                    mod_fwd_del = parser.OFPFlowMod(
                        datapath=datapath,
                        command=ofproto.OFPFC_DELETE_STRICT,
                        priority=priority,
                        out_port=ofproto.OFPP_ANY,
                        out_group=ofproto.OFPG_ANY,
                        match=match_fwd
                    )
                    datapath.send_msg(mod_fwd_del)

                    # Clean up reverse redirect flow
                    match_rev = parser.OFPMatch(
                        eth_type=0x0800,
                        ip_proto=6,
                        ipv4_src=hp_ip,
                        ipv4_dst=ip,
                        tcp_src=hp_port
                    )
                    mod_rev_del = parser.OFPFlowMod(
                        datapath=datapath,
                        command=ofproto.OFPFC_DELETE_STRICT,
                        priority=priority,
                        out_port=ofproto.OFPP_ANY,
                        out_group=ofproto.OFPG_ANY,
                        match=match_rev
                    )
                    datapath.send_msg(mod_rev_del)

                    # Also clean up any other reverse flows for this client from honeypot (e.g. past MTD targets)
                    match_rev_client = parser.OFPMatch(
                        eth_type=0x0800,
                        ip_proto=6,
                        ipv4_src=hp_ip,
                        ipv4_dst=ip
                    )
                    mod_rev_client_del = parser.OFPFlowMod(
                        datapath=datapath,
                        command=ofproto.OFPFC_DELETE,
                        priority=priority,
                        out_port=ofproto.OFPP_ANY,
                        out_group=ofproto.OFPG_ANY,
                        match=match_rev_client
                    )
                    datapath.send_msg(mod_rev_client_del)
                else:
                    match_coarse = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
                    mod = parser.OFPFlowMod(
                        datapath=datapath,
                        command=ofproto.OFPFC_DELETE_STRICT,
                        priority=priority,
                        out_port=ofproto.OFPP_ANY,
                        out_group=ofproto.OFPG_ANY,
                        match=match_coarse
                    )
                    datapath.send_msg(mod)

        self.logger.debug("Applied IP policy: IP=%s, Action=%s", ip, action.name)
