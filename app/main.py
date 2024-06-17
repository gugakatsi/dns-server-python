import copy
import argparse
import socket
import struct


class Header:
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

    # Setter and Getter for packet_id
    def get_packet_id(self):
        return self._packet_id

    def set_packet_id(self, packet_id):
        self._packet_id = packet_id

    packet_id = property(get_packet_id, set_packet_id)

    # Setter and Getter for qr_indicator
    def get_qr_indicator(self):
        return self._qr_indicator

    def set_qr_indicator(self, qr_indicator):
        self._qr_indicator = qr_indicator

    qr_indicator = property(get_qr_indicator, set_qr_indicator)

    # Setter and Getter for op_code
    def get_op_code(self):
        return self._op_code

    def set_op_code(self, op_code):
        self._op_code = op_code

    op_code = property(get_op_code, set_op_code)

    # Setter and Getter for aa
    def get_aa(self):
        return self._aa

    def set_aa(self, aa):
        self._aa = aa

    aa = property(get_aa, set_aa)

    # Setter and Getter for tc
    def get_tc(self):
        return self._tc

    def set_tc(self, tc):
        self._tc = tc

    tc = property(get_tc, set_tc)

    # Setter and Getter for rd
    def get_rd(self):
        return self._rd

    def set_rd(self, rd):
        self._rd = rd

    rd = property(get_rd, set_rd)

    # Setter and Getter for ra
    def get_ra(self):
        return self._ra

    def set_ra(self, ra):
        self._ra = ra

    ra = property(get_ra, set_ra)

    # Setter and Getter for z
    def get_z(self):
        return self._z

    def set_z(self, z):
        self._z = z

    z = property(get_z, set_z)

    # Setter and Getter for rcode
    def get_rcode(self):
        return self._rcode

    def set_rcode(self, rcode):
        self._rcode = rcode

    rcode = property(get_rcode, set_rcode)

    # Setter and Getter for qd_count
    def get_qd_count(self):
        return self._qd_count

    def set_qd_count(self, qd_count):
        self._qd_count = qd_count

    qd_count = property(get_qd_count, set_qd_count)

    # Setter and Getter for ancount
    def get_ancount(self):
        return self._ancount

    def set_ancount(self, ancount):
        self._ancount = ancount

    ancount = property(get_ancount, set_ancount)

    # Setter and Getter for nscount
    def get_nscount(self):
        return self._nscount

    def set_nscount(self, nscount):
        self._nscount = nscount

    nscount = property(get_nscount, set_nscount)

    # Setter and Getter for arcount
    def get_arcount(self):
        return self._arcount

    def set_arcount(self, arcount):
        self._arcount = arcount

    arcount = property(get_arcount, set_arcount)

    def build(self):
        flags = (self.qr_indicator << 15) | (self.op_code << 11) | (self.aa << 10) | \
            (self.tc << 9) | (self.rd << 8) | (self.ra << 7) | (self.z << 4) | self.rcode
        
        message = self.packet_id.to_bytes(2, byteorder='big')
        message += flags.to_bytes(2, byteorder='big')
        message += self.qd_count.to_bytes(2, byteorder='big')
        message += self.ancount.to_bytes(2, byteorder='big')
        message += self.nscount.to_bytes(2, byteorder='big')
        message += self.arcount.to_bytes(2, byteorder='big')

        return message

class Question:
    def __init__(self):
        self._name = None
        self._type = None
        self._klass = None

    # Setter and Getter for name
    def get_name(self):
        return self._name

    def set_name(self, name):
        self._name = name

    name = property(get_name, set_name)

    # Setter and Getter for type
    def get_type(self):
        return self._type

    def set_type(self, qtype):
        self._type = qtype

    type = property(get_type, set_type)

    # Setter and Getter for klass
    def get_klass(self):
        return self._klass

    def set_klass(self, klass):
        self._klass = klass

    klass = property(get_klass, set_klass)

    def encode_domain(self):
        labels = self.name.split('.')
        message = b''

        for label in labels:
            label_length = len(label)
            message += label_length.to_bytes(1, byteorder='big')
            message += label.encode('ascii')

        # End of the QNAME field in DNS is marked by a zero length byte
        message += b'\x00'

        return message

    def build(self):
        # domain label
        # 2 byte type
        # 2 byte class
        message = self.encode_domain()
        message += self.type.to_bytes(2, byteorder='big')
        message += self.klass.to_bytes(2, byteorder='big')

        return message
    
    def parse_name(self, data, offset):
        labels = []
        while True:
            length = data[offset]
            # Check if the length indicates a pointer (two highest bits are 1)
            if (length & 0xC0) == 0xC0:
                pointer = ((length & 0x3F) << 8) | data[offset + 1]
                offset += 2
                labels.append(self.parse_name(data, pointer)[0])
                break
            if length == 0:
                offset += 1
                break
            offset += 1
            labels.append(data[offset:offset + length].decode('ascii'))
            offset += length
        return '.'.join(labels), offset
    
    def parse(self, dns_payload):
        question_section = dns_payload[12:]  # Question section starts after the 12-byte header
        domain_name, index = self.parse_name(dns_payload, 12)
        print('parsed domain name', domain_name)

        # parse type and class
        type_offset = index
        self.type = int.from_bytes(dns_payload[type_offset:type_offset + 2], byteorder='big')
        klass_offset = type_offset + 2
        self.klass = int.from_bytes(dns_payload[klass_offset:klass_offset + 2], byteorder='big')

        # assign the domain name to the instance variable
        self.name = domain_name

        # return self and the new offset in the dns_payload
        return self, klass_offset + 2  # index after the parsed question section
        
class Answer:
    def __init__(self):
        self._name = None
        self._type = None
        self._klass = None
        self._ttl = None
        self._rdlength = None
        self._rdata = None

    # Getter and Setter for _name
    @property
    def name(self):
        return self._name

    @name.setter
    def name(self, value):
        self._name = value

    # Getter and Setter for _type
    @property
    def type(self):
        return self._type

    @type.setter
    def type(self, value):
        self._type = value

    # Getter and Setter for _klass
    @property
    def klass(self):
        return self._klass

    @klass.setter
    def klass(self, value):
        self._klass = value

    # Getter and Setter for _ttl
    @property
    def ttl(self):
        return self._ttl

    @ttl.setter
    def ttl(self, value):
        self._ttl = value

    # Getter and Setter for _rdlength
    @property
    def rdlength(self):
        return self._rdlength

    @rdlength.setter
    def rdlength(self, value):
        self._rdlength = value

    # Getter and Setter for _rdata
    @property
    def rdata(self):
        return self._rdata

    @rdata.setter
    def rdata(self, value):
        self._rdata = value

    def encode_domain(self):
        labels = self.name.split('.')
        message = b''

        for label in labels:
            label_length = len(label)
            message += label_length.to_bytes(1, byteorder='big')
            message += label.encode('ascii')

        # End of the QNAME field in DNS is marked by a zero length byte
        message += b'\x00'

        return message

    def build(self):
        message = self.encode_domain()
        message += self.type.to_bytes(2, byteorder='big')
        message += self.klass.to_bytes(2, byteorder='big')
        message += self.ttl.to_bytes(4, byteorder='big')
        rdata = socket.inet_aton(self.rdata) if isinstance(self.rdata, str) else self.rdata
        self.rdlength = len(rdata)
        message += self.rdlength.to_bytes(2, byteorder='big')
        message += rdata

        return message

    def parse(self, dns_payload, offset):
        domain_name, index = Question().parse_name(dns_payload, offset)
        self.name = domain_name

        self.type = int.from_bytes(dns_payload[index:index+2], byteorder='big')
        self.klass = int.from_bytes(dns_payload[index+2:index+4], byteorder='big')
        self.ttl = int.from_bytes(dns_payload[index+4:index+8], byteorder='big')
        self.rdlength = int.from_bytes(dns_payload[index+8:index+10], byteorder='big')
        self.rdata = dns_payload[index+10:index+10+self.rdlength]

        return self, index + 10 + self.rdlength
    
class DnsPacket:
    def __init__(self):
        self.header = Header()
        self.questions = []
        self.answers = []
        self.authority = []
        self.additional = []

    def build_from(self, query, resolver):
        query_clone = copy.deepcopy(query)
        header_clone = query_clone.header

        ip, port = resolver.split(":")
        print("port", port)

        port = int(port)
        dns_resolver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        if header_clone.qd_count > 1:
            # For each
            # - Gen header with qd_count = 1
            # - Get mapped question
            # -> Send req 
            # Parse and collect
            # - Parse each response
            # - Collect answers in list
            # Send tester the response
            # - New pack->header with answers = our collected list
            # - build response from it
            # - return it
            answers = []
            for index in range(len(query_clone.questions)):
                new_dns_pack = DnsPacket()
                new_header = copy.deepcopy(query.header)
                new_header.qd_count = 1
                new_dns_pack.header = new_header
                new_dns_pack.questions = [query_clone.questions[index]]
                
                forward_query = new_dns_pack.build(new_header, new_dns_pack.questions, new_dns_pack.answers)
                dns_resolver.sendto(forward_query, (ip, port))
                response, _ = dns_resolver.recvfrom(512)
                parsed_pack = DnsPacket().parse(response)
                answers.append(parsed_pack.answers[0])

            print('Answers', len(answers))
            response_pack = query_clone
            query_clone.answers = answers
            query_clone.header.qr_indicator = 1
            query_clone.header.ancount = len(answers)
            return response_pack.build(query_clone.header, query_clone.questions, query_clone.answers)
        else:
            forward_query = query.build(query.header, query.questions, [])
            dns_resolver.sendto(forward_query, (ip, port))
            
            response, _ = dns_resolver.recvfrom(512)
            return response

    def build(self, header, questions, answers):
        dns_packet = self.header.build()

        for question in questions:
            dns_packet += question.build()
        
        for answer in answers:
            dns_packet += answer.build()

        # for auth in self.authority:
        #     dns_packet += auth.build()

        # for add in self.additional:
        #     dns_packet += add.build()

        return dns_packet
    
    def parse(self, dns_payload):
        self.header.packet_id = int.from_bytes(dns_payload[0:2], byteorder='big')
        self.header.qr_indicator = (dns_payload[2] & 0x80) >> 7
        self.header.op_code = (dns_payload[2] & 0x78) >> 3
        self.header.aa = (dns_payload[2] & 0x04) >> 2
        self.header.tc = (dns_payload[2] & 0x02) >> 1
        self.header.rd = dns_payload[2] & 0x01
        self.header.ra = (dns_payload[3] & 0x80) >> 7
        self.header.z = (dns_payload[3] & 0x70) >> 4
        self.header.rcode = dns_payload[3] & 0x0F
        self.header.qd_count = int.from_bytes(dns_payload[4:6], byteorder='big')
        self.header.ancount = int.from_bytes(dns_payload[6:8], byteorder='big')
        self.header.nscount = int.from_bytes(dns_payload[8:10], byteorder='big')
        self.header.arcount = int.from_bytes(dns_payload[10:12], byteorder='big')

        index = 12
        if self.header.qd_count > 0:
            for _ in range(self.header.qd_count):
                question, index = Question().parse(dns_payload)
                self.questions.append(question)
        
        if self.header.ancount > 0:
            for _ in range(self.header.ancount):
                answer, index = Answer().parse(dns_payload, index)
                self.answers.append(answer)

        if self.header.nscount > 0:
            for _ in range(self.header.nscount):
                authority, index = Answer().parse(dns_payload, index)
                self.authority.append(authority)

        if self.header.arcount > 0:
            for _ in range(self.header.arcount):
                additional, index = Answer().parse(dns_payload, index)
                self.additional.append(additional)

        return self
    
    def __deepcopy__(self, memo):
        new_packet = DnsPacket()
        new_packet.header = copy.deepcopy(self.header, memo)
        new_packet.questions = copy.deepcopy(self.questions, memo)
        new_packet.answers = copy.deepcopy(self.answers, memo)
        new_packet.authority = copy.deepcopy(self.authority, memo)
        new_packet.additional = copy.deepcopy(self.additional, memo)
        return new_packet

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

    def parse_packet(self, packet, data_encoding_type):
        source_port = int.from_bytes(packet[0:2], byteorder='big')         
        dest_port = int.from_bytes(packet[2:4], byteorder='big')
        length = int.from_bytes(packet[4:6], byteorder='big')
        checksum = int.from_bytes(packet[6:8], byteorder='big')

        payload = packet[8:20] # payload after header?

        # Display parsed information
        print(f"Source Port: {source_port}")
        print(f"Destination Port: {dest_port}")
        print(f"Length: {length}")
        print(f"Checksum: {checksum}")
        print(f"Payload: {payload}")
        return payload

class DnsHandshake:
    def __init__(self) -> None:
        pass

    def build_response(self, header, questions, answers):
        answers = []
        header.rcode = 0 if header.op_code == 0 else 4 # rcode
        header.qr_indicator = 1
        if len(questions) > 0: 
            header.ancount = len(questions)
            for i in range(len(questions)):
                curr_question = questions[i]
                answer = Answer()
                answer.name = curr_question.name
                answer.type = 1
                answer.klass = 1
                answer.ttl = 60
                answer.rdlength = 4
                answer.rdata = '8.8.8.8'
                answers.append(answer)

        return header, answers

def main():
    # You can use print statements as follows for debugging, they'll be visible when running tests.
    print("Logs from your program will appear here!")

    parser = argparse.ArgumentParser()
    parser.add_argument("--resolver", help="IP address of the solver")
    args = parser.parse_args()
    print("ARGS", args)

    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.bind(("127.0.0.1", 2053))
    
    while True:
        try:
            buf, source = udp_socket.recvfrom(512)

            # Parse the response packet
            udp_manager = UDPPacket()
            received_udp_pack = udp_manager.parse_packet(buf, 'utf-8')

            response_packet = DnsPacket()
            response_packet.parse(buf)

            # # Print parsed information
            print("Parsed DNS Response Packet:")
            print("Header:")
            print("  ID:", response_packet.header.packet_id)
            print("  QR:", response_packet.header.qr_indicator)
            print("  OpCode:", response_packet.header.op_code)
            print("  AA:", response_packet.header.aa)
            print("  TC:", response_packet.header.tc)
            print("  RD:", response_packet.header.rd)
            print("  RA:", response_packet.header.ra)
            print("  Z:", response_packet.header.z)
            print("  RCode:", response_packet.header.rcode)
            print("  QDCount:", response_packet.header.qd_count)
            print("  ANCount:", response_packet.header.ancount)
            print("  NSCount:", response_packet.header.nscount)
            print("  ARCount:", response_packet.header.arcount)

            # building respone according to parsed pack
            # - Iterate questions && make answers
            # - 
            
            # dns_handshake = DnsHandshake()
            # header, answers = dns_handshake.build_response(response_packet.header, response_packet.questions, [])

            response = response_packet.build_from(response_packet, args.resolver)
            print("gen response", response)
    
            udp_socket.sendto(response, source)
        except Exception as e:
            print(f"Error receiving data: {e}")
            break


if __name__ == "__main__":
    main()
