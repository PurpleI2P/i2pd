/*
* Copyright (c) 2013-2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#ifndef HTTP_SERVER_H__
#define HTTP_SERVER_H__

#include <inttypes.h>
#include <string>
#include <string_view>
#include <memory>
#include <unordered_map>
#include <deque>
#include <vector>
#include <mutex>
#include <thread>
#include <boost/asio.hpp>
#include <sstream>
#include "HTTP.h"

namespace i2p
{
namespace http
{
	const size_t HTTP_CONNECTION_BUFFER_SIZE = 16384;
	const int TOKEN_EXPIRATION_TIMEOUT = 1800; // in seconds
	const int COMMAND_REDIRECT_TIMEOUT = 3; // in seconds
	const int TRANSIT_TUNNELS_LIMIT = 10000000;

	struct MetricsSample
	{
		uint64_t ts = 0;
		double inKBps = 0.0;
		double outKBps = 0.0;
		double transitKBps = 0.0;
		double tcsr = 0.0;
		uint32_t peers = 0;
		uint32_t transitTunnels = 0;
		uint32_t clientTunnels = 0;
		uint32_t routers = 0;
	};

	class HTTPConnection: public std::enable_shared_from_this<HTTPConnection>
	{
		public:

			HTTPConnection (std::string serverhost, std::shared_ptr<boost::asio::ip::tcp::socket> socket);
			void Receive ();

		private:

			void HandleReceive (const boost::system::error_code& ecode, std::size_t bytes_transferred);
			void Terminate     (const boost::system::error_code& ecode);

			bool RunRequest ();
			bool CheckAuth     (const HTTPReq & req, const std::string& client);
			std::string GetClientAddress (const HTTPReq & req) const;
			uint64_t GetAuthLockoutRemaining (const std::string& client) const;
			void HandleRequest (const HTTPReq & req, std::string_view body = {});
			void HandlePage    (const HTTPReq & req, HTTPRes & res, std::stringstream& data);
			void HandleCommand (const HTTPReq & req, std::string_view body, HTTPRes & res, std::stringstream& data);
			void HandleApiStats(HTTPRes & res);
			void HandleAsset   (const std::string& name, const std::string& version, HTTPRes & res);
			void SendReply     (HTTPRes&& res, std::string_view content, std::string_view contentType = "text/html; charset=utf-8");
			uint32_t CreateToken ();

		private:

			std::shared_ptr<boost::asio::ip::tcp::socket> m_Socket;
			char m_Buffer[HTTP_CONNECTION_BUFFER_SIZE + 1];
			size_t m_BufferLen;
			std::string m_SendBuffer;
			bool needAuth;
			std::string user;
			std::string pass;
			std::string expected_host;
			std::string m_FormAction; // foreign form target allowed by CSP of this reply

			static std::unordered_map<uint32_t, uint32_t> m_Tokens; // token->timestamp in seconds
	};

	class HTTPServer
	{
		public:

			HTTPServer (const std::string& address, int port);
			~HTTPServer ();

			void Start ();
			void Stop ();

		private:

			void Run ();
			void Accept ();
			void HandleAccept(const boost::system::error_code& ecode,
				std::shared_ptr<boost::asio::ip::tcp::socket> newSocket);
			void CreateConnection(std::shared_ptr<boost::asio::ip::tcp::socket> newSocket);
			void ScheduleMetricsSample ();

		private:

			bool m_IsRunning;
			std::unique_ptr<std::thread> m_Thread;
			boost::asio::io_context m_Service;
			boost::asio::executor_work_guard<boost::asio::io_context::executor_type> m_Work;
			boost::asio::ip::tcp::acceptor m_Acceptor;
			boost::asio::steady_timer m_MetricsTimer;
			std::string m_Hostname;
	};

	std::vector<MetricsSample> GetMetricsHistory ();
	void RecordMetricsSample ();
	void LoadWebconsoleOverrides ();
	bool SaveWebconsoleOverrides ();
	bool ResetWebconsoleOverrides ();
	bool HasWebconsoleOverrides ();

	//all the below functions are also used by Qt GUI, see mainwindow.cpp -> getStatusPageHtml
	enum OutputFormatEnum { forWebConsole, forQtUi };
	void ShowStatus (std::stringstream& s, bool includeHiddenContent, OutputFormatEnum outputFormat);
	void ShowLocalDestinations (std::stringstream& s);
	void ShowLeasesSets(std::stringstream& s);
	void ShowTunnels (std::stringstream& s);
	void ShowTransitTunnels (std::stringstream& s);
	void ShowTransports (std::stringstream& s);
	void ShowSAMSessions (std::stringstream& s);
	void ShowI2PTunnels (std::stringstream& s);
	void ShowLocalDestination (std::stringstream& s, const std::string& b32, uint32_t token);
	void ShowSAMSession (std::stringstream& s, const std::string& id);
	void ShowI2CPLocalDestination (std::stringstream& s, const std::string& id);
} // http
} // i2p

#endif /* HTTP_SERVER_H__ */
