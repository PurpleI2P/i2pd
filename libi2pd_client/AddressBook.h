/*
* Copyright (c) 2013-2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#ifndef ADDRESS_BOOK_H__
#define ADDRESS_BOOK_H__

#include <string.h>
#include <string>
#include <string_view>
#include <map>
#include <vector>
#include <iostream>
#include <mutex>
#include <future>
#include <memory>
#include <atomic>
#include <unordered_map>
#include <boost/asio.hpp>
#include "Base.h"
#include "Identity.h"
#include "Log.h"
#include "Destination.h"
#include "LeaseSet.h"

namespace i2p
{
namespace client
{
	const int INITIAL_SUBSCRIPTION_UPDATE_TIMEOUT = 3; // in minutes
	const int INITIAL_SUBSCRIPTION_RETRY_TIMEOUT = 1; // in minutes
	const int CONTINIOUS_SUBSCRIPTION_UPDATE_TIMEOUT = 720; // in minutes (12 hours)
	const int CONTINIOUS_SUBSCRIPTION_RETRY_TIMEOUT = 5; // in minutes
	const int CONTINIOUS_SUBSCRIPTION_MAX_NUM_RETRIES = 10; // then update timeout
	const int SUBSCRIPTION_REQUEST_TIMEOUT = 120; //in seconds
	const int ADDRESS_CACHE_EXPIRATION_TIMEOUT = 710; // in seconds
	const int ADDRESS_CACHE_UPDATE_INTERVAL = 76; // in seconds

	const uint16_t ADDRESS_RESOLVER_DATAGRAM_PORT = 53;
	const uint16_t ADDRESS_RESPONSE_DATAGRAM_PORT = 54;

	const size_t B33_ADDRESS_THRESHOLD = 52; // characters
	const size_t MAX_CONSOLE_SUBSCRIPTIONS = 32;
	const size_t MAX_SUBSCRIPTION_URL_LENGTH = 512;

	struct Address
	{
		enum { eAddressIndentHash, eAddressBlindedPublicKey, eAddressInvalid } addressType;
		i2p::data::IdentHash identHash;
		std::shared_ptr<i2p::data::BlindedPublicKey> blindedPublicKey;

		Address (std::string_view b32);
		Address (const i2p::data::IdentHash& hash);
		bool IsIdentHash () const { return addressType == eAddressIndentHash; };
		bool IsValid () const { return addressType != eAddressInvalid; };
		std::string ToBase32 () const;

		bool operator==(const Address& other) const;
	};

	inline std::string GetB32Address(const i2p::data::IdentHash& ident) { return ident.ToBase32().append(".b32.i2p"); }

	class AddressBookStorage // interface for storage
	{
		public:

			typedef std::map<std::string, std::shared_ptr<Address>, std::less<> > Addresses;

			virtual ~AddressBookStorage () {};
			virtual std::shared_ptr<const i2p::data::IdentityEx> GetAddress (const i2p::data::IdentHash& ident) = 0;
			virtual void AddAddress (std::shared_ptr<const i2p::data::IdentityEx> address) = 0;
			virtual void RemoveAddress (const i2p::data::IdentHash& ident) = 0;
			virtual void CleanUpCache () = 0;

			virtual bool Init () = 0;
			virtual int Load (Addresses& addresses) = 0;
			virtual int LoadLocal (Addresses& addresses) = 0;
			virtual int Save (const Addresses& addresses) = 0;

			virtual void SaveEtag (const i2p::data::IdentHash& subscription, const std::string& etag, const std::string& lastModified) = 0;
			virtual bool GetEtag (const i2p::data::IdentHash& subscription, std::string& etag, std::string& lastModified) = 0;
			virtual void ResetEtags () = 0;
	};

	struct AddressBookEntry
	{
		std::string name;
		Address address;
		uint64_t added; // seconds since epoch when it appeared, 0 if unknown
	};

	struct AddressBookSubscriptionInfo
	{
		enum Status { eNever = 0, eOK, eNotModified, eFailed };
		std::string url;
		bool fromConsole; // added in the web console, can be removed there
		Status lastStatus;
		uint64_t lastCheck; // seconds since epoch, 0 if never
		int lastNewHosts;
	};

	class AddressBookSubscription;
	class AddressResolver;
	class AddressBook
	{
		public:

			AddressBook ();
			~AddressBook ();
			void Start ();
			void ResetTimers (); // after the shared local destination is replaced
			void StartResolvers ();
			void Stop ();
			std::shared_ptr<const Address> GetAddress (std::string_view address);
			std::shared_ptr<const i2p::data::IdentityEx> GetFullAddress (const std::string& address);
			std::shared_ptr<const Address> FindAddress (std::string_view address);
			void LookupAddress (std::string_view address);
			void InsertAddress (const std::string& address, const std::string& jump); // for jump links
			void InsertFullAddress (std::shared_ptr<const i2p::data::IdentityEx> address);

			bool RecordExists (const std::string& address, const std::string& jump);

			bool LoadHostsFromStream (std::istream&& f, bool is_update, int * numNewHosts = nullptr);
			void DownloadComplete (bool success, const i2p::data::IdentHash& subscription, const std::string& etag, const std::string& lastModified);
			//This method returns the ".b32.i2p" address
			std::string ToAddress(const i2p::data::IdentHash& ident) { return GetB32Address(ident); }
			std::string ToAddress(std::shared_ptr<const i2p::data::IdentityEx> ident) { return ToAddress(ident->GetIdentHash ()); }

			bool GetEtag (const i2p::data::IdentHash& subscription, std::string& etag, std::string& lastModified);
			bool IsEnabled () const { return m_IsEnabled; }

			// for the web console
			std::vector<AddressBookEntry> GetEntries ();
			std::vector<AddressBookSubscriptionInfo> GetSubscriptions ();
			bool IsDownloading ();
			std::string AddSubscription (const std::string& url); // returns error, empty on success
			std::string RemoveSubscription (const std::string& url);
			std::string FetchSubscription (const std::string& url); // starts download in background
			static bool IsValidSubscriptionURL (const std::string& url);

		private:

			void StartSubscriptions ();
			void StopSubscriptions ();

			void LoadHosts ();
			void LoadSubscriptions ();
			void LoadLocal ();
			void LoadAddedTimes ();
			void SaveAddedTimes (); // m_AddressBookMutex must be locked
			bool SaveConsoleSubscriptions (); // m_SubscriptionsMutex must be locked
			bool IsDownloadingLocked (); // m_SubscriptionsMutex must be locked

			void HandleSubscriptionsUpdateTimer (const boost::system::error_code& ecode);

			void StartLookups ();
			void StopLookups ();
			void HandleLookupResponse (const i2p::data::IdentityEx& from, uint16_t fromPort, uint16_t toPort, const uint8_t * buf, size_t len);

			void ScheduleCacheUpdate ();

		private:

			std::mutex m_AddressBookMutex;
			AddressBookStorage::Addresses m_Addresses;
			std::map<i2p::data::IdentHash, std::shared_ptr<AddressResolver> > m_Resolvers; // local destination->resolver
			std::mutex m_LookupsMutex;
			std::map<uint32_t, std::string> m_Lookups; // nonce -> address
			AddressBookStorage * m_Storage;
			volatile bool m_IsLoaded;
			std::unordered_map<std::string, uint64_t> m_AddedTimes; // name -> when it was added, guarded by m_AddressBookMutex
			std::mutex m_SubscriptionsMutex; // m_Downloading, m_Subscriptions, m_ConsoleSubscriptions
			std::future<void> m_Downloading;
			int m_NumRetries;
			std::vector<std::shared_ptr<AddressBookSubscription> > m_Subscriptions, m_ConsoleSubscriptions;
			std::shared_ptr<AddressBookSubscription> m_DefaultSubscription; // in case if we don't know any addresses yet
			std::unique_ptr<boost::asio::steady_timer> m_SubscriptionsUpdateTimer, m_AddressCacheUpdateTimer;
			bool m_IsEnabled;
	};

	class AddressBookSubscription
	{
		public:

			AddressBookSubscription (AddressBook& book, std::string_view link);
			void CheckUpdates ();
			const std::string& GetLink () const { return m_Link; };
			AddressBookSubscriptionInfo::Status GetLastStatus () const { return m_LastStatus; };
			uint64_t GetLastCheck () const { return m_LastCheck; };
			int GetLastNewHosts () const { return m_LastNewHosts; };

		private:

			bool MakeRequest ();

		private:

			AddressBook& m_Book;
			std::string m_Link, m_Etag, m_LastModified;
			std::atomic<AddressBookSubscriptionInfo::Status> m_LastStatus { AddressBookSubscriptionInfo::eNever };
			std::atomic<uint64_t> m_LastCheck { 0 };
			std::atomic<int> m_LastNewHosts { 0 };
			bool m_NotModified = false;
			int m_NumNewHosts = 0; // download thread only
			i2p::data::IdentHash m_Ident;
			// m_Etag must be surrounded by ""
	};

	class AddressResolver
	{
		public:

			AddressResolver (std::shared_ptr<ClientDestination> destination);
			~AddressResolver ();
			void AddAddress (const std::string& name, const i2p::data::IdentHash& ident);

		private:

			void HandleRequest (const i2p::data::IdentityEx& from, uint16_t fromPort, uint16_t toPort, const uint8_t * buf, size_t len);

		private:

			std::shared_ptr<ClientDestination> m_LocalDestination;
			std::map<std::string, i2p::data::IdentHash> m_LocalAddresses;
	};
}
}

#endif
