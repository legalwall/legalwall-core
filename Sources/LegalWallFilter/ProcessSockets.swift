// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Darwin
import LegalWallRules

/// What the extension, running as root outside a sandbox, reads of processes: their list, start
/// times and sockets. A process that is gone, or whose PID has been reused, reads as nil.
public enum ProcessSockets {
    /// Every current process ID.
    public static func allPIDs() -> [pid_t] {
        let capacity = proc_listallpids(nil, 0) + 64
        guard capacity > 64 else { return [] }
        var pids = [pid_t](repeating: 0, count: Int(capacity))
        let count = Int(proc_listallpids(&pids, capacity * Int32(MemoryLayout<pid_t>.size)))
        return Array(pids.prefix(max(0, count)))
    }

    /// The process's open sockets.
    static func socketInfos(_ pid: pid_t) -> [socket_fdinfo] {
        let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard size > 0 else { return [] }
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.size)
        let got = Int(proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, size)) / MemoryLayout<proc_fdinfo>.size
        var found: [socket_fdinfo] = []
        for fd in fds.prefix(max(0, got)) where fd.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
            var info = socket_fdinfo()
            let r = proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &info, Int32(MemoryLayout<socket_fdinfo>.size))
            if r == Int32(MemoryLayout<socket_fdinfo>.size) { found.append(info) }
        }
        return found
    }

    static func owner(_ pid: pid_t) -> TunnelGuard.Owner? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard pid > 0, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return TunnelGuard.Owner(pid: pid, started: info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec)
    }

    static func sockets(of owner: TunnelGuard.Owner) -> TunnelGuard.Sockets? {
        guard self.owner(owner.pid) == owner else { return nil }
        var found = TunnelGuard.Sockets(ports: [], unboundPorts: [])
        for info in socketInfos(owner.pid) {
            guard Int(info.psi.soi_kind) == Int(SOCKINFO_IN), info.psi.soi_protocol == IPPROTO_UDP else { continue }
            let inet = info.psi.soi_proto.pri_in
            if inet.insi_fport != 0,
               let peer = bytes(inet.insi_vflag & UInt8(INI_IPV4) != 0, inet.insi_faddr.ina_46.i46a_addr4, inet.insi_faddr.ina_6) {
                found.peers.insert(peer)
            }
            let number = UInt16(bigEndian: UInt16(truncatingIfNeeded: inet.insi_lport))
            // Not bound yet: no port to identify it by.
            guard number != 0 else { continue }
            let port = String(number)
            found.ports.insert(port)
            if unbound(inet) { found.unboundPorts.insert(port) }
        }
        return found
    }

    /// The address and port a socket is connected to ("address port"); nil for none.
    static func peer(_ inet: in_sockinfo) -> String? {
        let port = UInt16(bigEndian: UInt16(truncatingIfNeeded: inet.insi_fport))
        guard port != 0 else { return nil }
        if inet.insi_vflag & UInt8(INI_IPV4) != 0 {
            let address = UInt32(bigEndian: inet.insi_faddr.ina_46.i46a_addr4.s_addr)
            return address == 0 ? nil : "\(IPv4.string(address)) \(port)"
        }
        let bytes = withUnsafeBytes(of: inet.insi_faddr.ina_6) { Array($0) }
        return bytes.allSatisfy { $0 == 0 } ? nil : "\(IPv6.string(bytes)) \(port)"
    }

    /// Whether the process holds a UDP socket connected to this address and port from one of these
    /// local addresses, so its datagrams leave from that address or not at all. False when the
    /// process is gone or nothing matches.
    static func connectedUDP(_ pid: pid_t, to ip: String, port: String, from locals: Set<String>) -> Bool {
        guard let remote = IPNetwork(address: ip)?.bytes, let number = UInt16(port), number != 0 else { return false }
        let own = Set(locals.compactMap { IPNetwork(address: $0)?.bytes })
        guard !own.isEmpty else { return false }
        return socketInfos(pid).contains { info in
            guard Int(info.psi.soi_kind) == Int(SOCKINFO_IN), info.psi.soi_protocol == IPPROTO_UDP else { return false }
            let inet = info.psi.soi_proto.pri_in
            let four = inet.insi_vflag & UInt8(INI_IPV4) != 0
            guard UInt16(bigEndian: UInt16(truncatingIfNeeded: inet.insi_fport)) == number,
                  bytes(four, inet.insi_faddr.ina_46.i46a_addr4, inet.insi_faddr.ina_6) == remote,
                  let local = bytes(four, inet.insi_laddr.ina_46.i46a_addr4, inet.insi_laddr.ina_6) else { return false }
            return own.contains(local)
        }
    }

    /// A socket's address: four bytes for IPv4, sixteen for IPv6; nil for none.
    private static func bytes(_ four: Bool, _ v4: in_addr, _ v6: in6_addr) -> [UInt8]? {
        if four {
            let a = UInt32(bigEndian: v4.s_addr)
            return a == 0 ? nil : [UInt8(a >> 24), UInt8(a >> 16 & 0xff), UInt8(a >> 8 & 0xff), UInt8(a & 0xff)]
        }
        let all = withUnsafeBytes(of: v6) { Array($0) }
        return all.allSatisfy { $0 == 0 } ? nil : all
    }

    /// No local address: each datagram takes the address of its current route.
    private static func unbound(_ inet: in_sockinfo) -> Bool {
        if inet.insi_vflag & UInt8(INI_IPV6) != 0 {
            return withUnsafeBytes(of: inet.insi_laddr.ina_6) { $0.allSatisfy { $0 == 0 } }
        }
        return inet.insi_laddr.ina_46.i46a_addr4.s_addr == 0
    }
}
