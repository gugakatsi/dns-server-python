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
        
        message = self.packet_id.to_bytes(2, byteorder = 'big')
        message += flags.to_bytes(2, byteorder = 'big')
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

    # def encode_domain(self):
    #     labels = self.name.split('.')
    #     root = labels[0]
    #     end = labels[1]
    #     len_of_root = ((len(root).bit_length() + 7) // 8).to_bytes(2, byteorder='big')
    #     len_of_end = ((len(end).bit_length() + 7) // 8).to_bytes(2, byteorder='big')

    #     message = len_of_root
    #     message += root.to_bytes(2, byteorder = 'big')
    #     message += len_of_end
    #     message += end.to_bytes(2, byteorder = 'big')

    #     return message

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
        message += self.type.to_bytes(2, byteorder = 'big')
        message += self.klass.to_bytes(2, byteorder = 'big')

        return message
    
def parse(self, dns_payload):
        def parse_name(data, offset):
            labels = []
            while True:
                length = data[offset]
                # Check if the length indicates a pointer (two highest bits are 1)
                if (length & 0xC0) == 0xC0:
                    pointer = ((length & 0x3F) << 8) | data[offset + 1]
                    offset += 2
                    labels.append(parse_name(data, pointer)[0])
                    break
                if length == 0:
                    offset += 1
                    break
                offset += 1
                labels.append(data[offset:offset + length].decode('ascii'))
                offset += length
            return '.'.join(labels), offset

        question_section = dns_payload[12:]  # Question section starts after the 12-byte header
        domain_name, index = parse_name(dns_payload, 12)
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
    
    def parse(self, dns_payload, offset):
        # answer_section starts at the given offset
        answer_section = dns_payload[offset:]
        domain_parts = []
        index = 0

        # parse domain name
        while True:
            length = answer_section[index]
            if length == 0:
                index += 1  # move past the zero length byte
                break
            if index > 0:
                domain_parts.append('.')
            domain_parts.append(answer_section[index + 1:index + 1 + length].decode('ascii'))
            index += 1 + length

        domain_name = ''.join(domain_parts)
        print('parsed domain name from answer:', domain_name)
        self.name = domain_name

        # parse type
        self.type = int.from_bytes(answer_section[index:index + 2], byteorder='big')
        index += 2

        # parse klass
        self.klass = int.from_bytes(answer_section[index:index + 2], byteorder='big')
        index += 2

        # parse ttl
        self.ttl = int.from_bytes(answer_section[index:index + 4], byteorder='big')
        index += 4

        # parse rdlength
        self.rdlength = int.from_bytes(answer_section[index:index + 2], byteorder='big')
        index += 2

        # parse rdata
        self.rdata = answer_section[index:index + self.rdlength]
        index += self.rdlength

        return self, offset + index
    
    def build(self):
        try:
            message = self.encode_domain()

            # Add 2-byte type
            message += self._type.to_bytes(2, byteorder='big')

            # Add 2-byte class
            message += self._klass.to_bytes(2, byteorder='big')

            # Add 4-byte TTL
            message += self._ttl.to_bytes(4, byteorder='big')

            # Add 2-byte RDLENGTH
            message += self._rdlength.to_bytes(2, byteorder='big')

            # Add RDATA (assuming it's an IPv4 address for this example)
            rdata_bytes = socket.inet_aton(self._rdata)
            message += rdata_bytes

            return message
        except AttributeError as e:
            raise ValueError(f"Missing attribute: {e}")

class Record:
    def __init__(self):
        self._name = None
        self._type = None
        self._klass = None
        self._ttl = None
        self._len = None

    # Setter and Getter for name
    def get_name(self):
        return self._name

    def set_name(self, name):
        self._name = name

    name = property(get_name, set_name)

    # Setter and Getter for type
    def get_type(self):
        return self._type

    def set_type(self, rtype):
        self._type = rtype

    type = property(get_type, set_type)

    # Setter and Getter for klass
    def get_klass(self):
        return self._klass

    def set_klass(self, klass):
        self._klass = klass

    klass = property(get_klass, set_klass)

    # Setter and Getter for ttl
    def get_ttl(self):
        return self._ttl

    def set_ttl(self, ttl):
        self._ttl = ttl

    ttl = property(get_ttl, set_ttl)

    # Setter and Getter for len
    def get_len(self):
        return self._len

    def set_len(self, length):
        self._len = length

    len = property(get_len, set_len)

    def build(self):
        pass

class DNSMessage:
    def __init__(self):
        self.header = Header()
        self.question = Question()
        self.answer = Answer()
    
    def parse_message(self, dns_payload):
        # DNS Header format (12 bytes)
        header_format = '!HHHHHH'
        header_fields = struct.unpack(header_format, dns_payload[:12])

        # Extract fields from the DNS header
        identification = header_fields[0]
        flags = header_fields[1]
        qr = (flags >> 15) & 0b1  # QR bit (1 bit)
        opcode = (flags >> 11) & 0b1111  # Opcode (4 bits)
        aa = (flags >> 10) & 0b1  # Authoritative Answer (1 bit)
        tc = (flags >> 9) & 0b1  # Truncation (1 bit)
        rd = (flags >> 8) & 0b1  # Recursion Desired (1 bit)
        ra = (flags >> 7) & 0b1  # Recursion Available (1 bit)
        z = (flags >> 4) & 0b111  # Reserved (3 bits)
        rcode = flags & 0b1111  # Response Code (4 bits)
        qd_count = header_fields[2]  # Question count
        an_count = header_fields[3]  # Answer count
        ns_count = header_fields[4]  # Authority count
        ar_count = header_fields[5]  # Additional count

        # Display parsed information
        print("Parsed DNS Header:")
        print(f"  Identification: {identification}")
        print(f"  QR: {qr}")
        print(f"  Opcode: {opcode}")
        print(f"  AA: {aa}")
        print(f"  TC: {tc}")
        print(f"  RD: {rd}")
        print(f"  RA: {ra}")
        print(f"  Z: {z}")
        print(f"  RCODE: {rcode}")
        print(f"  Question Count: {qd_count}")
        print(f"  Answer Count: {an_count}")
        print(f"  Authority Count: {ns_count}")
        print(f"  Additional Count: {ar_count}")

        # Assuming self.header exists and has these attributes
        self.header.packet_id = identification
        self.header.qr_indicator = qr
        self.header.op_code = opcode
        self.header.aa = aa
        self.header.tc = tc
        self.header.rd = rd
        self.header.ra = ra
        self.header.z = z
        self.header.rcode = rcode
        self.header.qd_count = qd_count
        self.header.ancount = an_count
        self.header.nscount = ns_count
        self.header.arcount = ar_count

        # now parse questions according to header
        # -
        if qd_count > 0:
            q, last_index = self.question.parse(dns_payload)

        # parse answers if any
        # - 
        if an_count > 0:
            self.answer.parse(dns_payload, last_index)

        return self
    
    def build_message(self, dns_header, dns_questions, dns_answers, dns_records):
        print("answer count", dns_header.ancount)
        header_message = dns_header.build()
        questions_message = dns_questions.build() if dns_header.qd_count > 0 else None
        records_message = dns_records.build()
        answers_message = dns_answers.build() if dns_header.ancount > 0 else None

        # print('header message', header_message)
        # print('questions message', questions_message)

        message = header_message
        if questions_message != None: message += questions_message
        if answers_message != None: message += answers_message
        if records_message != None: message += records_message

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
        print(f"Payload: {payload.decode(data_encoding_type)}")
        return payload
        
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

            udp_manager = UDPPacket()
            dns_payload = udp_manager.parse_packet(buf, 'utf-8')

            received_message = DNSMessage()
            dns_payload_parsed = received_message.parse_message(buf)

            dns_header = dns_payload_parsed.header
            dns_header.qr_indicator = 1
            # dns_header.set_packet_id(dns_payload_parsed.header.packet_id)
            # dns_header.set_qr_indicator(1)
            # dns_header.set_op_code(dns_payload_parsed.header.op_code)
            # dns_header.set_aa(0)
            # dns_header.set_tc(0)
            # dns_header.set_rd(dns_payload_parsed.header.rd)
            # dns_header.set_ra(0)
            # dns_header.set_z(0)
            dns_header.rcode = 0 if dns_payload_parsed.header.op_code == 0 else 4
            # dns_header.set_qd_count(1) # 1
            dns_header.ancount = 1
            # dns_header.set_nscount(0)
            # dns_header.set_arcount(0)
    
            dns_answers = Answer()
            dns_answers.name = dns_payload_parsed.question.name
            dns_answers.type = 1
            dns_answers.klass = 1
            dns_answers.ttl = 60
            dns_answers.rdlength = 4
            dns_answers.rdata = '8.8.8.8'

            dns_records = Record()

            # Final message
            dns_message = DNSMessage()
            response = dns_message.build_message(dns_header, dns_payload_parsed.question, dns_answers, dns_records)

            udp_socket.sendto(response, source)
        except Exception as e:
            print(f"Error receiving data: {e}")
            break


if __name__ == "__main__":
    main()
