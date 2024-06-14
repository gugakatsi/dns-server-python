import socket

class DNSMessage:
    def __init__(self):
        self.packet_id = None
        self.qr_indicator = None
        self.op_code = None
        self.aa = None
        self.tc = None
        self.rd = None
        self.ra = None
        self.z = None
        self.rcode = None
        self.qd_count = None
        self.ancount = None
        self.nscount = None
        self.arcount = None
    
    def set_packet_id(self, packet_id):
        self.packet_id = packet_id

    def get_packet_id(self):
        return self.packet_id

    def set_qr_indicator(self, qr_indicator):
        self.qr_indicator = qr_indicator

    def get_qr_indicator(self):
        return self.qr_indicator

    def set_op_code(self, op_code):
        self.op_code = op_code

    def get_op_code(self):
        return self.op_code

    def set_aa(self, aa):
        self.aa = aa

    def get_aa(self):
        return self.aa

    def set_tc(self, tc):
        self.tc = tc

    def get_tc(self):
        return self.tc

    def set_rd(self, rd):
        self.rd = rd

    def get_rd(self):
        return self.rd

    def set_ra(self, ra):
        self.ra = ra

    def get_ra(self):
        return self.ra

    def set_z(self, z):
        self.z = z

    def get_z(self):
        return self.z

    def set_rcode(self, rcode):
        self.rcode = rcode

    def get_rcode(self):
        return self.rcode

    def set_qd_count(self, qd_count):
        self.qd_count = qd_count

    def get_qd_count(self):
        return self.qd_count

    def set_ancount(self, ancount):
        self.ancount = ancount

    def get_ancount(self):
        return self.ancount

    def set_nscount(self, nscount):
        self.nscount = nscount

    def get_nscount(self):
        return self.nscount

    def set_arcount(self, arcount):
        self.arcount = arcount

    def get_arcount(self):
        return self.arcount
    
    def parse_message(self):
        pass
    
    def build_message(self):
        flags = (self.qr_indicator << 15) | (self.op_code << 11) | (self.aa << 10) | \
            (self.tc << 9) | (self.rd << 8) | (self.ra << 7) | (self.z << 4) | self.rcode
        
        message = self.packet_id.to_bytes(2, byteorder = 'big')
        message += flags.to_bytes(2, byteorder = 'big')
        message += self.qd_count.to_bytes(2, byteorder='big')
        message += self.ancount.to_bytes(2, byteorder='big')
        message += self.nscount.to_bytes(2, byteorder='big')
        message += self.arcount.to_bytes(2, byteorder='big')

        return message

class UDPPacket:
    def __init__(self):
        pass

    def build_packet(self, src_port, dest_port, data):
        # create udp packet
        length = 8 + len(data) # data len = sum of bits of self.object
        checksum = 0 #

        # Src port, Dest port, Length, Checksum
        header = src_port.to_bytes(2, byteorder = 'big') + \
                 dest_port.to_bytes(2, byteorder = 'big') + \
                 length.to_bytes(2, byteorder = 'big') + \
                 checksum.to_bytes(2, byteorder = 'big')

        # complete
        packet = header + data.encode()
        return packet

    def parse_packet(self, packet):
        pass         
        
    def send_packet():
        pass


def main():
    # You can use print statements as follows for debugging, they'll be visible when running tests.
    print("Logs from your program will appear here!")

    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.bind(("127.0.0.1", 2053))
    
    while True:
        try:
            buf, source = udp_socket.recvfrom(512)

            print("Received ", buf.decode())

            dns_message = DNSMessage()
            dns_message.set_packet_id(1234)
            dns_message.set_qr_indicator(1)
            dns_message.set_op_code(0)
            dns_message.set_aa(0)
            dns_message.set_tc(0)
            dns_message.set_rd(0)
            dns_message.set_ra(0)
            dns_message.set_z(0)
            dns_message.set_rcode(0)
            dns_message.set_qd_count(0)
            dns_message.set_ancount(0)
            dns_message.set_nscount(0)
            dns_message.set_arcount(0)

            response = dns_message.build_message()

            udp_socket.sendto(response, source)
        except Exception as e:
            print(f"Error receiving data: {e}")
            break


if __name__ == "__main__":
    main()
