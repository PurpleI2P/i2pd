/*
* Copyright (c) 2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#ifndef TORRENTS_RPC_H__
#define TORRENTS_RPC_H__

#ifndef NO_TORRENTS

#include <inttypes.h>
#include <array>
#include <memory>
#include <string>
#include <string_view>
#include <map>
#include <mutex>
#include <unordered_map>
#include <optional>
#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include "util.h"

namespace i2p
{
namespace torrents
{
	class TorrentsRPCServer;
	class TorrentsTunnel;
	class TorrentsRPCSession: public std::enable_shared_from_this<TorrentsRPCSession>
	{
		public:

			TorrentsRPCSession (TorrentsRPCServer& server, boost::asio::ip::tcp::socket&& s);

			void ReceiveRequest ();

		private:

			void HandleRequest (const boost::system::error_code& ecode, size_t bytes_transferred);
			void SendResponse (boost::beast::http::status result, std::string_view data = "", bool isOptions = false);
			void SendUnauthorizedResponse (bool suppressWwwAuthenticate = false);
			void SendRedirectResponse (std::string_view location);

			void HandleWeb (const boost::beast::http::request<boost::beast::http::string_body>& req);
			void HandleWebSession (const boost::beast::http::request<boost::beast::http::string_body>& req, std::string_view rpcPath);
			std::string GetClientAddress (const boost::beast::http::request<boost::beast::http::string_body>& req) const;

		private:

			TorrentsRPCServer& m_Server;
			boost::asio::ip::tcp::socket m_Socket;
			boost::beast::flat_buffer m_ReceiveBuffer;
			boost::beast::http::request_parser<boost::beast::http::string_body> m_RequestParser;
			boost::beast::http::response<boost::beast::http::string_body> m_Response;
			std::optional<boost::beast::http::response<boost::beast::http::file_body> > m_WebResponse;
	};

	class TorrentsRPCServer final: private i2p::util::RunnableServiceWithWork
	{
		public:

			TorrentsRPCServer (std::string_view address, uint16_t port);

			auto& GetService () { return GetIOService (); }
			void Start ();
			void Stop ();

			void AddTunnel (std::string_view path, std::shared_ptr<TorrentsTunnel> tunnel,
				bool auth = false, const std::string& user = "", const std::string& pass = "");
			std::shared_ptr<TorrentsTunnel> GetTunnel (std::string_view path) const;
			std::pair<bool, std::string> GetAuth (std::string_view path) const; // return (required, auth string)
			bool IsAuthRequired (std::string_view path) const;
			bool CheckAuth (std::string_view path, std::string_view authHeader) const;

			// browser sessions of the web UI (HttpOnly cookie instead of stored credentials)
			std::string CreateWebSession (std::shared_ptr<TorrentsTunnel> tunnel, bool persistent);
			bool CheckWebSession (std::shared_ptr<TorrentsTunnel> tunnel, std::string_view cookieHeader);
			void DeleteWebSessions (std::string_view cookieHeader);
			// login brute force protection per client address
			uint64_t GetAuthLockoutRemaining (const std::string& client);
			void RecordAuthResult (const std::string& client, bool success);

			std::pair<boost::asio::ip::tcp::endpoint, std::string> GetTunnelEndpoint (std::shared_ptr<TorrentsTunnel> tunnel) const;

			const auto& GetTunnels() const { return m_Tunnels; }
			const auto& GetAcceptor() const { return m_Acceptor; }

		private:

			void Accept ();

		private:

			struct AuthEntry
			{
				std::string user;
				std::string basicHeader;
				bool isSha256 = false;
				std::string salt;
				std::array<uint8_t, 32> passHash{};
			};

			struct WebSession
			{
				std::weak_ptr<TorrentsTunnel> tunnel;
				uint64_t expires = 0;
			};

			struct AuthFailure
			{
				int count = 0;
				uint64_t lastFailure = 0;
				uint64_t lockedUntil = 0;
			};

			boost::asio::ip::tcp::acceptor m_Acceptor;
			std::map<std::string, std::weak_ptr<TorrentsTunnel>, std::less<> > m_Tunnels; // path->tunnel
			std::mutex m_SessionsMutex;
			std::unordered_map<std::string, WebSession> m_WebSessions; // sha256 (token) -> session
			std::unordered_map<std::string, AuthFailure> m_AuthFailures; // client address -> failures
			std::map<std::string, AuthEntry, std::less<> > m_Auth; // path -> auth config
	};
}
}

#endif

#endif
