#include <iostream>
#include <vector>
#include <string>
#include <thread>
#include <mutex>
#include <winsock2.h>
#include <ws2tcpip.h>
#include "tls.h"

#pragma comment(lib, "ws2_32.lib")

#define PORT 8080
#define BUFFER_SIZE 1024

class Client {
private:
    SOCKET sock;
	std::unique_ptr<TLSChannel> tlsChannel;
    bool running = false;

    void ReceiveMessages() {
        //char buffer[BUFFER_SIZE];
        while (running) {
            //memset(buffer, 0, BUFFER_SIZE);
            //int bytes = recv(sock, buffer, BUFFER_SIZE, 0);
			std::string msg = tlsChannel->receive();
            if (msg.size() <= 0) {
                std::cout << "\nDisconnected from server.\n";
                Stop();
                break;
            }
            //std::cout << "\n" << buffer << "\nYou: ";
			std::cout << "\n" << msg << "\nYou: ";
            fflush(stdout);
        }
    }

public:
    bool Start() {
        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
            std::cerr << "WSAStartup failed\n";
            return false;
        }

        sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock == INVALID_SOCKET) {
            std::cerr << "Socket creation failed\n";
            WSACleanup();
            return false;
        }

        sockaddr_in serverAddr{};
        serverAddr.sin_family = AF_INET;
        serverAddr.sin_port = htons(PORT);
        inet_pton(AF_INET, "127.0.0.1", &serverAddr.sin_addr);

        if (connect(sock, (sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) {
            std::cerr << "Connection failed\n";
            closesocket(sock);
            WSACleanup();
            return false;
        }

        running = true;
        std::cout << "Connected to chat server!\n";
		tlsChannel.reset(TLSChannel::Create(sock, true));
        if (tlsChannel == nullptr) {
            std::cerr << "TLS Channel creation failed\n";
            Stop();
            return false;
		}
        std::thread(&Client::ReceiveMessages, this).detach();
        return true;
    }

    void Stop() {
        running = false;
        closesocket(sock);
        WSACleanup();
    }

    void SendMessage(const std::string& message) {
        if (running) /*send(sock, message.c_str(), (int)message.size(), 0);*/
			tlsChannel->send(message);
    }
};


int main() {
    Client client;
    if (!client.Start()) return 1;

    std::string msg;
    while (true) {
        std::cout << "You: ";
        std::getline(std::cin, msg);
        if (msg == "exit") {
            client.SendMessage(msg);
            break;
        }
        client.SendMessage(msg);
    }

    client.Stop();
    return 0;
}
