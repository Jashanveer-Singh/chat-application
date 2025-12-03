#include <iostream>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <algorithm>
#include <winsock2.h>
#include <ws2tcpip.h>
#include "tls.h"

#pragma comment(lib, "ws2_32.lib")

#define PORT 8080
#define BUFFER_SIZE 1024

struct Client {
	SOCKET socket;
	std::shared_ptr<TLSChannel> tlsChannel;

	explicit Client(SOCKET socket)
		: socket(socket),
		  tlsChannel(TLSChannel::Create(socket, false)) // Server-side TLSChannel
	{
	}

	void send(std::string msg) {
		tlsChannel->send(msg);
	}

	std::string receive() {
		return tlsChannel->receive();
	}

	bool operator==(const Client& otherClinet) {
		return socket == otherClinet.socket;
	}

	bool operator!=(const Client& otherClient) {
		return !(*this == otherClient);
	}
};

class Server {
	SOCKET serverSocket;
	/*std::vector<SOCKET> clients;
	std::vector<TLSChannel> tlsChannels;*/
	std::vector<Client> clients;
	std::vector<std::thread> clientThreads;
	std::mutex threadsMutex;
	std::mutex clientsMutex;
	bool running;

	void BroadcastMessage(const std::string& msg, Client sender) {
		std::lock_guard<std::mutex> lock(clientsMutex);
		for (auto client : clients) {
			if (client != sender)
				client.send(msg);
		}
	}

	void HandleClient(Client client) {
		std::string welcome = "Welcome! Type 'exit' to leave.\n";
		//send(clientSocket, welcome.c_str(), (int)welcome.size(), 0);

		while (running) {
			//memset(buffer, 0, BUFFER_SIZE);
			std::string msg = client.receive();
			//int bytes = recv(clientSocket, buffer, BUFFER_SIZE, 0);
			if (msg.size() <= 0) {
				std::lock_guard<std::mutex> lock(clientsMutex);

				DisconnectClient(client);
				break;
			}

			if (msg == "exit" || msg == "exit\n" || msg == "exit\r\n") {
				std::lock_guard<std::mutex> lock(clientsMutex);

				DisconnectClient(client);
				break;
			}

			std::cout << "Client " << client.socket << ": " << msg << std::endl;
			BroadcastMessage("Client " + std::to_string((int)client.socket) + ": " + msg, client);
		}
	}

	void DisconnectClient(Client client) {
		std::cout << "Client " << client.socket << " disconnected.\n";
		closesocket(client.socket);
		clients.erase(std::remove(clients.begin(), clients.end(), client), clients.end());
	}

public:

	bool start() {
		WSADATA wsaData;
		if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
			std::cerr << "WSAStartup failed\n";
			return false;
		}

		serverSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if (serverSocket == INVALID_SOCKET) {
			std::cerr << "Socket creation failed\n";
			WSACleanup();
			return false;
		}

		sockaddr_in serverAddr{};
		serverAddr.sin_family = AF_INET;
		serverAddr.sin_addr.s_addr = INADDR_ANY;
		serverAddr.sin_port = htons(PORT);

		if (bind(serverSocket, (sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) {
			std::cerr << "Bind failed\n";
			closesocket(serverSocket);
			WSACleanup();
			return false;
		}

		if (listen(serverSocket, SOMAXCONN) == SOCKET_ERROR) {
			std::cerr << "Listen failed\n";
			closesocket(serverSocket);
			WSACleanup();
			return false;
		}

		std::cout << "Server started on port " << PORT << "\n";

		running = true;
		std::thread([this]() {
			while (running) {
				sockaddr_in clientAddr;
				int addrLen = sizeof(clientAddr);
				SOCKET clientSocket = accept(serverSocket, (sockaddr*)&clientAddr, &addrLen);

				if (clientSocket == INVALID_SOCKET)
					continue;
				Client client{ clientSocket };
				{
					std::lock_guard<std::mutex> lock(clientsMutex);
					clients.push_back(client);
				}

				std::cout << "New client connected: " << clientSocket << "\n";
				{
					std::lock_guard<std::mutex> lock(threadsMutex);
					clientThreads.emplace_back(&Server::HandleClient, this, client);

				}
			}
			}).detach();

		return true;
	}

	void Stop() {
		running = false;
		closesocket(serverSocket);

		{
			std::lock_guard<std::mutex> lock(clientsMutex);
			std::cout << "disconnecting all clients\n";
			while(clients.size()) {
				DisconnectClient(clients[0]);
			}
		}

		{
			std::lock_guard<std::mutex> lock(threadsMutex);
			for (auto& clientThread : clientThreads) {
				if (clientThread.joinable())
					clientThread.join();
			}
			clientThreads.clear();
		}
		WSACleanup();
	}

	void SendMessage(const std::string& message) {
		BroadcastMessage("SERVER: " + message, Client(INVALID_SOCKET));
	}

};

int main() {

	Server server;
	if (!server.start()) return 1;

	std::string adminMessage;
	while (true) {
		std::getline(std::cin, adminMessage);
		if (adminMessage == "exit") break;
		server.SendMessage(adminMessage);
	}

	server.Stop();
	return 0;
}
