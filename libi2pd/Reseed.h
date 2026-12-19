/*
* Copyright (c) 2013-2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#ifndef RESEED_H
#define RESEED_H

#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <filesystem>
#include <boost/asio.hpp>
#include "Identity.h"
#include "Crypto.h"
#include "HTTP.h"

namespace i2p
{
namespace data
{
	constexpr int MAX_NUM_RESEED_ATTEMPTS = 10;
	constexpr int RESEED_CONNECT_TIMEOUT = 5; // in seconds
	constexpr int RESEED_EXCHANGE_TIMEOUT = 60; // in seconds
	constexpr int RESEED_WAITING_INTERVAL = 30; // in second
	constexpr int RESEED_GIVEUP_TIMEOUT = 180; // in seconds
	constexpr int RESEED_MAX_NUM_REDIRECTS = 5;

	class Reseeder
	{
		typedef Tag<512> PublicKey;

		public:

			Reseeder();
			~Reseeder();
			void Bootstrap ();
			int ReseedFromServers ();
			int ProcessSU3File (const std::filesystem::path& filename);
			int ProcessZIPFile (const std::filesystem::path& filename);

			void LoadCertificates ();

		private:

			int ReseedFromSU3Url (const std::string& url, bool isHttps = true);
			void LoadCertificate (const std::string& filename);

			int ProcessSU3Stream (std::istream& s);
			int ProcessZIPStream (std::istream& s, uint64_t contentLength);

			bool FindZipDataDescriptor (std::istream& s);

			std::string HttpsRequest (const std::string& address, int numRedirects = 0);
			std::string YggdrasilRequest (const std::string& address, int numRedirects = 0);
			template<typename Stream>
			std::string ReseedRequest (boost::asio::io_context& service, Stream& s, const i2p::http::URL& url, int numRedirects = 0);

		private:

			std::map<std::string, PublicKey> m_SigningKeys;
	};
}
}

#endif
