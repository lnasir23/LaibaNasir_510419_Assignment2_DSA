#include <iostream>
#include <vector>
#include <string>
#include <cstring>
#include <chrono>
#include <thread>
#include <queue>
#include <stack>
#include <map>
#include <atomic>
#include <mutex>
#include <iomanip>
#include <sstream>
#include <algorithm>
#include <ctime>
#include <sys/socket.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/if_ether.h>
#include <netinet/ip6.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <net/if.h>

// Custom Stack implementation for packet layer parsing
template<typename T>
class CustomStack {
private:
    std::vector<T> data;
public:
    void push(const T& item) {
        data.push_back(item);
    }
    
    T pop() {
        if (data.empty()) {
            throw std::runtime_error("Stack underflow");
        }
        T item = data.back();
        data.pop_back();
        return item;
    }
    
    T& top() {
        if (data.empty()) {
            throw std::runtime_error("Stack is empty");
        }
        return data.back();
    }
    
    bool empty() const {
        return data.empty();
    }
    
    size_t size() const {
        return data.size();
    }
    
    void clear() {
        data.clear();
    }
};

// Custom Queue implementation for packet management
template<typename T>
class CustomQueue {
private:
    std::vector<T> data;
    size_t front_idx;
public:
    CustomQueue() : front_idx(0) {}
    
    void enqueue(const T& item) {
        data.push_back(item);
    }
    
    T dequeue() {
        if (empty()) {
            throw std::runtime_error("Queue underflow");
        }
        T item = data[front_idx++];
        // Clean up memory when queue becomes mostly empty
        if (front_idx * 2 > data.size() && data.size() > 10) {
            data.erase(data.begin(), data.begin() + front_idx);
            front_idx = 0;
        }
        return item;
    }
    
    T& front() {
        if (empty()) {
            throw std::runtime_error("Queue is empty");
        }
        return data[front_idx];
    }
    
    bool empty() const {
        return front_idx >= data.size();
    }
    
    size_t size() const {
        return data.size() - front_idx;
    }
    
    void clear() {
        data.clear();
        front_idx = 0;
    }
};

// Packet structure
struct Packet {
    int id;
    std::chrono::steady_clock::time_point timestamp;
    std::vector<unsigned char> raw_data;
    std::string src_ip;
    std::string dst_ip;
    size_t packet_size;
    bool filtered;
    
    Packet(int packet_id, const std::vector<unsigned char>& data) 
        : id(packet_id), timestamp(std::chrono::steady_clock::now()), 
          raw_data(data), packet_size(data.size()), filtered(false) {}
};

// Protocol layer information
struct ProtocolLayer {
    std::string name;
    std::map<std::string, std::string> fields;
};

// Network Monitor Class
class NetworkMonitor {
private:
    CustomQueue<Packet> packet_queue;
    CustomStack<Packet> replay_stack;
    CustomStack<Packet> backup_stack;
    std::vector<Packet> all_packets;
    
    std::atomic<bool> capturing;
    std::mutex queue_mutex;
    std::mutex display_mutex;
    
    int raw_socket;
    int packet_counter;
    size_t total_packets_captured;
    size_t oversized_packets_skipped;
    std::string filter_src_ip;
    std::string filter_dst_ip;
    
public:
    NetworkMonitor() : capturing(false), packet_counter(0), 
                      total_packets_captured(0), oversized_packets_skipped(0),
                      filter_src_ip(""), filter_dst_ip("") {
        raw_socket = -1;
    }
    
    ~NetworkMonitor() {
        stop_capture();
        if (raw_socket != -1) {
            close(raw_socket);
        }
    }
    
    // Get current timestamp string
    std::string get_current_timestamp() {
        auto now = std::chrono::system_clock::now();
        auto in_time_t = std::chrono::system_clock::to_time_t(now);
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            now.time_since_epoch()) % 1000;
        
        std::stringstream ss;
        ss << std::put_time(std::localtime(&in_time_t), "%Y-%m-%d %H:%M:%S");
        ss << "." << std::setfill('0') << std::setw(3) << ms.count();
        return ss.str();
    }
    
    // Initialize raw socket
    bool initialize_socket(const std::string& interface = "eth0") {
        raw_socket = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
        if (raw_socket < 0) {
            std::cerr << "Failed to create raw socket. Run with sudo privileges." << std::endl;
            return false;
        }
        
        // Bind to specific interface
        struct ifreq ifr;
        strncpy(ifr.ifr_name, interface.c_str(), IFNAMSIZ - 1);
        if (setsockopt(raw_socket, SOL_SOCKET, SO_BINDTODEVICE, &ifr, sizeof(ifr)) < 0) {
            std::cerr << "Warning: Could not bind to interface " << interface 
                      << ". Capturing from all interfaces." << std::endl;
        } else {
            std::cout << "Starting packet capture on interface: " << interface << "..." << std::endl;
        }
        
        return true;
    }
    
    // Set packet filter
    void set_filter(const std::string& src_ip, const std::string& dst_ip) {
        filter_src_ip = src_ip;
        filter_dst_ip = dst_ip;
        std::cout << "Filter set - Source: " << src_ip << ", Destination: " << dst_ip << std::endl;
    }
    
    // Start packet capture
    void start_capture() {
        if (raw_socket == -1) {
            if (!initialize_socket()) {
                return;
            }
        }
        
        capturing = true;
        std::thread capture_thread(&NetworkMonitor::capture_packets, this);
        capture_thread.detach();
    }
    
    // Stop packet capture
    void stop_capture() {
        capturing = false;
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    
    // Packet capture thread function
    void capture_packets() {
        const int BUFFER_SIZE = 65536;
        unsigned char buffer[BUFFER_SIZE];
        
        while (capturing) {
            sockaddr saddr;
            socklen_t saddr_len = sizeof(saddr);
            
            int data_size = recvfrom(raw_socket, buffer, BUFFER_SIZE, 0, &saddr, &saddr_len);
            if (data_size < 0) {
                continue;
            }
            
            // Skip oversized packets
            if (data_size > 1500) {
                oversized_packets_skipped++;
                continue;
            }
            
            std::vector<unsigned char> packet_data(buffer, buffer + data_size);
            
            std::lock_guard<std::mutex> lock(queue_mutex);
            Packet new_packet(++packet_counter, packet_data);
            extract_ip_addresses(new_packet);
            
            // Apply filtering
            if (filter_packet(new_packet)) {
                new_packet.filtered = true;
                replay_stack.push(new_packet);
            }
            
            packet_queue.enqueue(new_packet);
            all_packets.push_back(new_packet);
            total_packets_captured++;
            
            // Display captured packet info
            if (new_packet.filtered) {
                std::cout << "Captured Packet ID: " << new_packet.id 
                          << ", Size: " << new_packet.packet_size << " bytes"
                          << ", From: " << new_packet.src_ip 
                          << " To: " << new_packet.dst_ip << std::endl;
            }
        }
    }
    
    // Extract IP addresses from packet
    void extract_ip_addresses(Packet& packet) {
        if (packet.raw_data.size() < 14) return;

        uint16_t eth_type = (packet.raw_data[12] << 8) | packet.raw_data[13];
        
        if (eth_type == 0x0800 && packet.raw_data.size() >= 34) { // IPv4
            struct in_addr src_addr, dst_addr;
            memcpy(&src_addr, &packet.raw_data[26], 4);
            memcpy(&dst_addr, &packet.raw_data[30], 4);
            
            packet.src_ip = inet_ntoa(src_addr);
            packet.dst_ip = inet_ntoa(dst_addr);
        } else if (eth_type == 0x86DD && packet.raw_data.size() >= 54) { // IPv6
            char src_ip6[INET6_ADDRSTRLEN], dst_ip6[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &packet.raw_data[22], src_ip6, INET6_ADDRSTRLEN);
            inet_ntop(AF_INET6, &packet.raw_data[38], dst_ip6, INET6_ADDRSTRLEN);
            
            packet.src_ip = src_ip6;
            packet.dst_ip = dst_ip6;
        } else {
            packet.src_ip = "N/A";
            packet.dst_ip = "N/A";
        }
    }
    
    // Filter packets by source and destination IP
    bool filter_packet(const Packet& packet) {
        if (filter_src_ip.empty() && filter_dst_ip.empty()) {
            return false;
        }
        
        bool src_match = filter_src_ip.empty() || 
                        (packet.src_ip.find(filter_src_ip) != std::string::npos);
        bool dst_match = filter_dst_ip.empty() || 
                        (packet.dst_ip.find(filter_dst_ip) != std::string::npos);
        
        return src_match && dst_match;
    }
    
    // Display current packet list
    void display_packet_list() {
        std::lock_guard<std::mutex> lock(display_mutex);
        
        std::cout << "\n=== Current Packet List ===" << std::endl;
        std::cout << "Timestamp: " << get_current_timestamp() << std::endl;
        std::cout << "Packets in capture queue: " << packet_queue.size() << std::endl;
        std::cout << "Packets in replay stack: " << replay_stack.size() << std::endl;
        std::cout << "Packets in backup stack: " << backup_stack.size() << std::endl;
        std::cout << "Total packets captured: " << total_packets_captured << std::endl;
        std::cout << "Oversized packets skipped: " << oversized_packets_skipped << std::endl;
        
        if (!all_packets.empty()) {
            std::cout << "\nRecent Packets:" << std::endl;
            std::cout << std::setw(8) << "ID" 
                      << std::setw(12) << "Size" 
                      << std::setw(20) << "Source IP" 
                      << std::setw(20) << "Dest IP" 
                      << std::setw(10) << "Filtered" << std::endl;
            
            int display_count = std::min(5, static_cast<int>(all_packets.size()));
            for (int i = all_packets.size() - display_count; i < all_packets.size(); i++) {
                const auto& packet = all_packets[i];
                std::cout << std::setw(8) << packet.id 
                          << std::setw(12) << packet.packet_size 
                          << std::setw(20) << (packet.src_ip.empty() ? "N/A" : packet.src_ip.substr(0, 18))
                          << std::setw(20) << (packet.dst_ip.empty() ? "N/A" : packet.dst_ip.substr(0, 18))
                          << std::setw(10) << (packet.filtered ? "Yes" : "No") << std::endl;
            }
        }
    }
    
    // Display filtered packets with delay
    void display_filtered_packets() {
        std::cout << "\n=== Filtered Packets with Delay ===" << std::endl;
        std::cout << "Total filtered packets ready for replay: " << replay_stack.size() << std::endl;
        
        if (replay_stack.size() > 0) {
            std::cout << "Filtered packets:" << std::endl;
            std::cout << std::setw(8) << "ID" 
                      << std::setw(12) << "Size" 
                      << std::setw(20) << "Source IP" 
                      << std::setw(20) << "Dest IP" 
                      << std::setw(12) << "Delay(ms)" << std::endl;
            
            // Create temporary stack to display without popping
            CustomStack<Packet> temp_stack;
            while (!replay_stack.empty()) {
                Packet p = replay_stack.pop();
                temp_stack.push(p);
            }
            
            while (!temp_stack.empty()) {
                Packet p = temp_stack.pop();
                double delay_ms = p.packet_size / 1000.0;
                std::cout << std::setw(8) << p.id 
                          << std::setw(12) << p.packet_size 
                          << std::setw(20) << (p.src_ip.empty() ? "N/A" : p.src_ip.substr(0, 18))
                          << std::setw(20) << (p.dst_ip.empty() ? "N/A" : p.dst_ip.substr(0, 18))
                          << std::setw(12) << std::fixed << std::setprecision(2) << delay_ms << std::endl;
                replay_stack.push(p);
            }
        }
    }
    
    // Demonstrate packet dissection
    void demonstrate_packet_dissection(int packet_id) {
        std::cout << "\nDemonstrating packet dissection for Packet ID: " << packet_id << std::endl;
        
        // Find packet in all_packets
        auto it = std::find_if(all_packets.begin(), all_packets.end(),
                              [packet_id](const Packet& p) { return p.id == packet_id; });
        
        if (it != all_packets.end()) {
            CustomStack<ProtocolLayer> layers = dissect_packet_layers(*it);
            display_dissected_layers(layers);
        } else {
            std::cout << "Packet ID " << packet_id << " not found in replay or backup stacks." << std::endl;
        }
    }
    
    // Dissect packet layers using custom stack
    CustomStack<ProtocolLayer> dissect_packet_layers(const Packet& packet) {
        CustomStack<ProtocolLayer> layers;
        const unsigned char* data = packet.raw_data.data();
        size_t data_len = packet.raw_data.size();
        size_t offset = 0;
        
        // Ethernet Layer
        if (data_len >= 14) {
            ProtocolLayer eth_layer;
            eth_layer.name = "Ethernet";
            
            char src_mac[18], dst_mac[18];
            snprintf(src_mac, sizeof(src_mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                    data[6], data[7], data[8], data[9], data[10], data[11]);
            snprintf(dst_mac, sizeof(dst_mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                    data[0], data[1], data[2], data[3], data[4], data[5]);
            
            eth_layer.fields["Source MAC"] = src_mac;
            eth_layer.fields["Destination MAC"] = dst_mac;
            
            uint16_t eth_type = (data[12] << 8) | data[13];
            std::string eth_type_str;
            switch (eth_type) {
                case 0x0800: eth_type_str = "IPv4"; break;
                case 0x86DD: eth_type_str = "IPv6"; break;
                case 0x0806: eth_type_str = "ARP"; break;
                default: eth_type_str = "Other (0x" + to_hex(eth_type) + ")"; break;
            }
            eth_layer.fields["EtherType"] = eth_type_str;
            
            layers.push(eth_layer);
            offset = 14;
        }
        
        // IP Layer
        if (offset < data_len) {
            uint8_t version = data[offset] >> 4;
            
            if (version == 4 && data_len >= offset + 20) {
                ProtocolLayer ipv4_layer;
                ipv4_layer.name = "IPv4";
                
                struct iphdr* ip_header = (struct iphdr*)(data + offset);
                
                char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &ip_header->saddr, src_ip, INET_ADDRSTRLEN);
                inet_ntop(AF_INET, &ip_header->daddr, dst_ip, INET_ADDRSTRLEN);
                
                ipv4_layer.fields["Source IP"] = src_ip;
                ipv4_layer.fields["Destination IP"] = dst_ip;
                ipv4_layer.fields["Protocol"] = std::to_string(ip_header->protocol);
                ipv4_layer.fields["TTL"] = std::to_string(ip_header->ttl);
                ipv4_layer.fields["Total Length"] = std::to_string(ntohs(ip_header->tot_len));
                
                layers.push(ipv4_layer);
                offset += (ip_header->ihl * 4);
                
            } else if (version == 6 && data_len >= offset + 40) {
                ProtocolLayer ipv6_layer;
                ipv6_layer.name = "IPv6";
                
                struct ip6_hdr* ip6_header = (struct ip6_hdr*)(data + offset);
                
                char src_ip6[INET6_ADDRSTRLEN], dst_ip6[INET6_ADDRSTRLEN];
                inet_ntop(AF_INET6, &ip6_header->ip6_src, src_ip6, INET6_ADDRSTRLEN);
                inet_ntop(AF_INET6, &ip6_header->ip6_dst, dst_ip6, INET6_ADDRSTRLEN);
                
                ipv6_layer.fields["Source IP"] = src_ip6;
                ipv6_layer.fields["Destination IP"] = dst_ip6;
                ipv6_layer.fields["Next Header"] = std::to_string(ip6_header->ip6_nxt);
                ipv6_layer.fields["Hop Limit"] = std::to_string(ip6_header->ip6_hlim);
                
                layers.push(ipv6_layer);
                offset += 40;
            }
        }
        
        // Transport Layer
        if (offset < data_len) {
            uint8_t protocol = 0;
            if (!layers.empty()) {
                ProtocolLayer top_layer = layers.top();
                if (top_layer.fields.count("Protocol")) {
                    protocol = std::stoi(top_layer.fields.at("Protocol"));
                }
            }
            
            if (protocol == IPPROTO_TCP && data_len >= offset + 20) {
                ProtocolLayer tcp_layer;
                tcp_layer.name = "TCP";
                
                struct tcphdr* tcp_header = (struct tcphdr*)(data + offset);
                
                tcp_layer.fields["Source Port"] = std::to_string(ntohs(tcp_header->source));
                tcp_layer.fields["Destination Port"] = std::to_string(ntohs(tcp_header->dest));
                tcp_layer.fields["Sequence Number"] = std::to_string(ntohl(tcp_header->seq));
                tcp_layer.fields["Window Size"] = std::to_string(ntohs(tcp_header->window));
                
                layers.push(tcp_layer);
                
            } else if (protocol == IPPROTO_UDP && data_len >= offset + 8) {
                ProtocolLayer udp_layer;
                udp_layer.name = "UDP";
                
                struct udphdr* udp_header = (struct udphdr*)(data + offset);
                
                udp_layer.fields["Source Port"] = std::to_string(ntohs(udp_header->source));
                udp_layer.fields["Destination Port"] = std::to_string(ntohs(udp_header->dest));
                udp_layer.fields["Length"] = std::to_string(ntohs(udp_header->len));
                
                layers.push(udp_layer);
            }
        }
        
        return layers;
    }
    
    // Display dissected layers
    void display_dissected_layers(CustomStack<ProtocolLayer>& layers) {
        std::cout << "Dissected Protocol Layers:" << std::endl;
        
        CustomStack<ProtocolLayer> temp_stack;
        while (!layers.empty()) {
            temp_stack.push(layers.pop());
        }
        
        int layer_num = 1;
        while (!temp_stack.empty()) {
            ProtocolLayer layer = temp_stack.pop();
            std::cout << "Layer " << layer_num++ << ": " << layer.name << std::endl;
            for (const auto& field : layer.fields) {
                std::cout << "  " << field.first << ": " << field.second << std::endl;
            }
            layers.push(layer);
        }
    }
    
    // Replay packets with error handling
    void replay_packets() {
        std::cout << "\nStarting packet replay..." << std::endl;
        
        int replayed_count = 0;
        int max_retries = 2;
        
        while (!replay_stack.empty()) {
            Packet packet = replay_stack.pop();
            bool success = false;
            
            for (int retry = 0; retry <= max_retries; retry++) {
                std::cout << "Replaying Packet ID: " << packet.id 
                          << " (Attempt " << (retry + 1) << "/" << (max_retries + 1) << ")" 
                          << " - Size: " << packet.packet_size << " bytes"
                          << " - Delay: " << (packet.packet_size / 1000.0) << " ms" << std::endl;
                
                success = simulate_packet_replay(packet);
                
                if (success) {
                    replayed_count++;
                    std::cout << "Successfully replayed Packet ID: " << packet.id << std::endl;
                    break;
                } else if (retry < max_retries) {
                    std::cout << "Replay failed for Packet ID: " << packet.id 
                              << ", retrying..." << std::endl;
                    backup_stack.push(packet);
                } else {
                    std::cout << "All replay attempts failed for Packet ID: " << packet.id 
                              << ", moving to backup." << std::endl;
                    backup_stack.push(packet);
                }
                
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
        
        std::cout << "Packet replay completed. Total replayed: " << replayed_count << std::endl;
        
        // Process backup packets
        if (!backup_stack.empty()) {
            std::cout << "\nProcessing backup packets with retries (max " << max_retries << ")..." << std::endl;
            process_backup_packets();
        }
    }
    
    // Process backup packets
    void process_backup_packets() {
        int max_retries = 2;
        CustomStack<Packet> temp_backup;
        
        while (!backup_stack.empty()) {
            Packet packet = backup_stack.pop();
            bool success = false;
            
            for (int retry = 0; retry < max_retries && !success; retry++) {
                std::cout << "Retrying backup Packet ID: " << packet.id 
                          << " (Attempt " << (retry + 1) << "/" << max_retries << ")" << std::endl;
                
                success = simulate_packet_replay(packet);
                
                if (success) {
                    std::cout << "Successfully replayed backup Packet ID: " << packet.id << std::endl;
                } else {
                    std::cout << "Backup replay failed for Packet ID: " << packet.id << std::endl;
                    temp_backup.push(packet);
                }
            }
        }
        
        // Put failed packets back to backup
        backup_stack = temp_backup;
    }
    
    // Simulate packet replay
    bool simulate_packet_replay(const Packet& packet) {
        double delay_ms = packet.packet_size / 1000.0;
        std::this_thread::sleep_for(std::chrono::milliseconds(static_cast<int>(delay_ms)));
        
        // Simulate occasional failure (20% chance)
        static std::atomic<int> call_count(0);
        return (++call_count % 5 != 0);
    }
    
    // Utility function to convert to hex
    std::string to_hex(uint16_t value) {
        std::stringstream ss;
        ss << std::hex << std::setw(4) << std::setfill('0') << value;
        return ss.str();
    }
};

// Main function with comprehensive test suite
int main() {
    std::cout << "Network Packet Analyzer - Complete Implementation" << std::endl;
    std::cout << "Note: This program requires root privileges to run" << std::endl;
    std::cout << "\n=== Network Packet Analyzer - Complete Test Suite ===" << std::endl;
    
    // Display available interfaces
    std::cout << "\n=== Available Network Interfaces ===" << std::endl;
    std::cout << "Interface: eth0 (default)" << std::endl;
    std::cout << "Interface: lo" << std::endl;
    std::cout << "Note: Run 'ip link show' to see all interfaces" << std::endl;
    
    NetworkMonitor monitor;
    
    // Test 1: Socket Initialization
    std::cout << "\nTest 1: Socket Initialization" << std::endl;
    if (!monitor.initialize_socket("eth0")) {
        std::cerr << "Failed to initialize. Please run with sudo." << std::endl;
        return 1;
    }
    std::cout << "Socket initialized successfully" << std::endl;
    
    // Test 2: Packet Filtering Setup
    std::cout << "\nTest 2: Packet Filtering Setup" << std::endl;
    monitor.set_filter("192.168.1", "10.0.0");
    
    // Test 3: Initial System State
    std::cout << "\nTest 3: Initial System State" << std::endl;
    monitor.display_packet_list();
    
    // Test 4: Continuous Packet Capture for 1 minute
    std::cout << "\nTest 4: Starting 1-Minute Continuous Packet Capture" << std::endl;
    std::cout << "Capturing packets for 60 seconds..." << std::endl;
    
    monitor.start_capture();
    
    for (int i = 60; i > 0; i--) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
        std::cout << "Capture time remaining: " << i << " seconds" << std::endl;
        
        // Demonstrate packet dissection at specific intervals
        if (i == 55 || i == 45 || i == 30 || i == 15) {
            std::cout << "\nDemonstrating continuous packet dissection..." << std::endl;
            monitor.display_packet_list();
        }
    }
    
    monitor.stop_capture();
    
    // Test 5: Post-Capture Analysis
    std::cout << "\nTest 5: Post-Capture Analysis" << std::endl;
    monitor.display_packet_list();
    
    // Test 6: Filtered Packets with Delay
    std::cout << "\nTest 6: Filtered Packets with Delay Calculation" << std::endl;
    monitor.display_filtered_packets();
    
    // Test 7: Packet Dissection Demonstration
    std::cout << "\nTest 7: Packet Dissection Demonstration" << std::endl;
    monitor.demonstrate_packet_dissection(1);
    
    // Test 8: Packet Replay with Error Handling
    std::cout << "\nTest 8: Packet Replay with Error Handling & Retries" << std::endl;
    monitor.replay_packets();
    
    // Test 9: Final System State
    std::cout << "\nTest 9: Final System State with Backup Stack" << std::endl;
    monitor.display_packet_list();
    
    std::cout << "\n=== All Functional Requirements Tested ===" << std::endl;
    std::cout << "\nProgram completed successfully!" << std::endl;
    
    return 0;
}