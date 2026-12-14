#!/usr/bin/env python3
"""Answer every UDP datagram on a port, by default with the container's hostname.

    udp-answer PORT [--bind ADDRESS] [--answer TEXT] [--group GROUP:INTERFACE]...

--bind listens on one address only, so answers come from the address the client sent to.
--group joins a multicast group on an interface, and may be given more than once.

One process reads and answers each datagram in turn. The tests used `socat
UDP-RECVFROM:PORT,fork SYSTEM:hostname` before, which leaves a datagram unanswered now and
then: its child process passes the datagram on to the command's input, and when the command
has already printed its answer and exited, that write fails with EPIPE and the child exits
without sending the answer on.
"""

import argparse
import socket
import struct


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("port", type=int)
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--answer", default=socket.gethostname())
    parser.add_argument("--group", action="append", default=[])
    args = parser.parse_args()

    answer = (args.answer + "\n").encode()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.bind, args.port))
    for group in args.group:
        address, interface = group.split(":")
        # struct ip_mreqn: the group, any local address, the interface's index.
        request = struct.pack(
            "=4s4si",
            socket.inet_aton(address),
            socket.inet_aton("0.0.0.0"),
            socket.if_nametoindex(interface),
        )
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, request)
    while True:
        _, peer = sock.recvfrom(65535)
        try:
            sock.sendto(answer, peer)
        except OSError:
            # The rules may reject the answer (an ICMP error comes back on the socket).
            pass


if __name__ == "__main__":
    main()
