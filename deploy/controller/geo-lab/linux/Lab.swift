import Foundation
import Virtualization
import Darwin
final class Boot: NSObject, VZVirtualMachineDelegate {
    var machines: [VZVirtualMachine] = []
    var ends: [FileHandle] = []
    var done = 0
    func guestDidStop(_ vm: VZVirtualMachine) {
        done += 1
        print("stopped", done)
        if done == machines.count { exit(0) }
    }
    func virtualMachine(_ vm: VZVirtualMachine, didStopWithError error: Error) {
        print(error)
        exit(2)
    }
    func run() throws {
        let names = Array(CommandLine.arguments.dropFirst())
        guard !names.isEmpty && names.count <= 4 else { exit(2) }
        var networks = names.map { _ in [VZVirtioNetworkDeviceConfiguration]() }
        for i in names.indices.dropFirst() {
            var fds = [Int32](repeating: -1, count: 2)
            guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0 else { exit(3) }
            for j in 0..<2 {
                let handle = FileHandle(fileDescriptor: fds[j], closeOnDealloc: true)
                ends.append(handle)
                let nic = VZVirtioNetworkDeviceConfiguration()
                nic.macAddress = VZMACAddress(string: "02:00:00:10:0\(i):0\(j)")!
                nic.attachment = VZFileHandleNetworkDeviceAttachment(fileHandle: handle)
                networks[j == 0 ? 0 : i].append(nic)
            }
        }
        for (i, name) in names.enumerated() {
            let cfg = VZVirtualMachineConfiguration()
            cfg.cpuCount = 2
            cfg.memorySize = 640 * 1024 * 1024
            let linux = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: "Image"))
            linux.initialRamdiskURL = URL(fileURLWithPath: name+".cpio.gz")
            linux.commandLine = "console=hvc0 panic=1 quiet init=/init"
            cfg.bootLoader = linux
            cfg.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
            cfg.networkDevices = networks[i]
            let share = VZVirtioFileSystemDeviceConfiguration(tag: "rosetta")
            share.share = try VZLinuxRosettaDirectoryShare()
            cfg.directorySharingDevices = [share]
            let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
            serial.attachment = try VZFileSerialPortAttachment(url: URL(fileURLWithPath: name+".log"),append:false)
            cfg.serialPorts = [serial]
            try cfg.validate()
            let machine = VZVirtualMachine(configuration:cfg)
            machine.delegate = self
            machines.append(machine)
        }
        for vm in machines {
            vm.start { result in if case .failure(let err) = result { print(err); exit(1) } }
        }
    }
}
let boot = Boot()
DispatchQueue.main.async {
    do {try boot.run()} catch {print(error);exit(1)}
}
DispatchQueue.main.asyncAfter(deadline:.now()+180) { print("expired"); exit(4) }
dispatchMain()
