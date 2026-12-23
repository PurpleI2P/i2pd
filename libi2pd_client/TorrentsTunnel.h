/*
* Copyright (c) 2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#ifndef NO_TORRENTS

#ifndef TORRENTS_TUNNEL_H__
#define TORRENTS_TUNNEL_H__

#include <string>
#include <string_view>
#include <memory>
#include <filesystem>
#include <array>
#include <vector>
#include <list>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <mutex>
#include <functional>
#include <future>
#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include "HTTP.h"
#include "I2PService.h"
#include "util.h"
#include "BoostStream.h"
#include "Torrents.h"
#include "TorrentsDHT.h"

namespace i2p
{
namespace torrents
{
	constexpr uint16_t TORRENT_PORT = 6881; //  not used by required by protocol
	constexpr uint16_t DATAGRAM_TRACKER_DEFAULT_PORT = 6969;
	constexpr int TRACKER_RESPONSE_TIMEOUT = 8; // in seconds
	constexpr int DATAGRAM_TRACKER_TRANSACTION_TIMEOUT = 10000; // in milliseconds
	constexpr int DATAGRAM_TRACKER_CONNECTION_EXPIRATION = 60000; // in milliseconds
	constexpr int TRACKER_REQUESTS_CHECK_TIMEOUT = 1900; // in milliseconds
	constexpr int RECONNECT_INTERVAL = 45; // in seconds
	constexpr int RECONNECT_INTERVAL_VARIANCE = 30; // in seconds
	constexpr int RECONNECT_CHECK_INTERVAL = 30; // in seconds
	constexpr int TRACKER_REQUESTS_INTERVAL_VARIANCE = 3000; // in milliseconds
	constexpr int TRACKER_INITIAL_REQUEST_INTERVAL_VARIANCE = 31000; // in milliseconds
	constexpr int TRACKER_INITIAL_REQUEST_BATCH_SIZE = 50;
	constexpr int PEER_KEEP_ALIVE_CHECK_INTERVAL = 15; // in seconds
	constexpr int TORRENTS_STATUS_UPDATE_INTERVAL = 9; // in seconds
	constexpr int TORRENTS_STATUS_UPDATE_INTERVAL_VARIANCE = 7; // in seconds
	constexpr int TORRENTS_STATUS_UPDATE_CHECK_INTERVAL = 8; // in seconds
	constexpr int TRACKER_MAX_NUM_WANT = 25;
	constexpr int MAX_NUM_PEERS_TO_CONNECT = 25;

	enum DatagramTrackerAction
	{
		eDatagramTrackerActionConnect = 0,
		eDatagramTrackerActionAnnounce = 1,
		eDatagramTrackerActionError = 3
	};

	enum TrackerAnnounceEvent
	{
		eTrackerAnnounceEventNone = 0,
		eTrackerAnnounceEventCompleted = 1,
		eTrackerAnnounceEventStarted = 2,
		eTrackerAnnounceEventStopped = 3,
		eTrackerNumAnnounceEvents
	};

	constexpr std::array<std::string_view, eTrackerNumAnnounceEvents> TrackerAnnounceEventStr
	{
		"", "completed", "started", "stopped"
	};

	class TorrentsTunnel final: public i2p::client::I2PService
	{
		private:

			class DiskIOService: private i2p::util::RunnableServiceWithWork
			{
				public:

					DiskIOService (): RunnableServiceWithWork ("TDiskIO") {}
					auto& GetService () { return GetIOService (); }
					void Start () { StartIOService (); }
					void Stop () { StopWorkAndFinishTasks (); }
			};

			struct Verification
			{
				std::shared_ptr<Torrent> torrent;
				bool restart; // start torrent after verification
				bool isFinalCheck; // of finished download
				bool cancelled;
				bool filesFailed; // can't be read or renamed
				std::vector<size_t> damagedPieces;
			};

			using TrackerInfo = std::tuple<i2p::http::URL, bool, uint64_t, uint64_t, uint16_t>;
			// (announce url, common, connection_id, connection expiration time in monotonic milliseconds, connection from_port)

		public:

			TorrentsTunnel (std::string_view name, std::shared_ptr<i2p::client::ClientDestination> localDestination,
				std::string_view torrentsDir, std::string_view trackers = "", bool dht = true, std::string_view dhtFileName = "",
				bool web = true);

			void Start () override;
			void Stop () override;
			auto& GetDiskIOService () { return m_DiskIOService.GetService (); };

			const std::string& GetPeerID () const { return m_PeerID; }
			const std::filesystem::path& GetTorrentsDir () const { return m_TorrentsDir; }
			std::string GetTrackerAnnounce (size_t id) const { return (id < m_Trackers.size ()) ? std::get<0>(m_Trackers[id]).to_string () : ""; }
			size_t GetNumTrackers () const { return m_Trackers.size (); }
			int AddTracker (std::string_view announce, bool isCommon); // tarckerID or -1 if not inserted
			std::shared_ptr<Torrent> FindTorrent (const Torrent::InfoHash& infoHash) const;
			std::shared_ptr<Torrent> FindTorrentByID (int id) const;
			std::vector<int> GetTorrentIDs () const;
			std::list<std::shared_ptr<Torrent> > GetTorrents () const;
			std::pair<std::shared_ptr<Torrent>, int> AddTorrent (std::string_view torrentFileContent); // retrun (torrent, id)
			std::pair<std::shared_ptr<Torrent>, int> AddMagnet (std::string_view magnet); // return (torrent, id)
			std::pair<std::shared_ptr<Torrent>, int> AddInfoHash (const Torrent::InfoHash& infoHash);
			void UpdateTorrentInfo (std::shared_ptr<Torrent> torrent); // magnet
			bool RemoveTorrent (int id, bool deleteFiles);
			void RemoveAllTorrents (bool deleteFiles);
			bool StopTorrent (int id);
			void StopAllTorrents ();
			bool StartTorrent (int id);
			void StartAllTorrents ();
			bool VerifyTorrent (int id);
			bool ReannounceTorrent (int id);
			void ReannounceAllTorrents ();
			void ConnectToNewPeers (std::shared_ptr<Torrent> torrent, std::unordered_set<i2p::data::IdentHash>& newPeers, PeerConnectionOrigin origin);
			void SendDHTPingQuery (const i2p::data::IdentHash& toIdent, uint16_t toPort);
			std::pair<uint16_t, uint16_t> GetDHTPorts () const { return { m_DHT ? m_DHT->GetPort () : 0, m_DHT ? m_DHT->GetRPort () : 0 }; }
			bool SupportsDHT () const { return (bool)m_DHT; }
			const std::unique_ptr<TorrentsDHT>& GetDHT () const { return m_DHT; }
			void StartDHT ();
			void StopDHT ();
			bool SupportsWeb () const { return m_Web; }

			const char* GetName() const override { return m_Name.c_str (); }

		private:


			void Accept ();
			void ReadTorrentFile (const std::filesystem::path& torrentFilePath);
			void SaveTorrentFile (std::shared_ptr<Torrent> torrent);
			void InitTorrentFiles (std::shared_ptr<Torrent> torrent);
			void SaveMagnetFile (std::shared_ptr<Torrent> torrent);
			void ReadMagnetFile (const std::filesystem::path& magnetFilePath);
			std::pair<std::shared_ptr<Torrent>, int> AddMagnet (const Torrent::InfoHash& infoHash, std::string_view name, std::string_view announce);
			std::pair<int, bool> InsertTorrent (std::shared_ptr<Torrent> torrent); // returns id > 0 if success and 0 if failed, true if innserted
			void RemoveTorrent (std::shared_ptr<Torrent> torrent, bool deleteFiles);
			int FindTorrentID (std::shared_ptr<Torrent> torrent) const; // 0 if not found
			void CompleteTorrent (std::shared_ptr<Torrent> torrent);
			void VerifyAndCompleteTorrent (std::shared_ptr<Torrent> torrent);
			void StopTorrent (std::shared_ptr<Torrent> torrent);
			void StartTorrent (std::shared_ptr<Torrent> torrent);
			bool RequestTracker (size_t trackerID, std::shared_ptr<Torrent> torrent, TrackerAnnounceEvent event);
			void RequestTorrentTrackers (std::shared_ptr<Torrent> torrent, TrackerAnnounceEvent event);
			void TrackerRequestSent (const boost::beast::error_code& ecode, size_t bytes_transferred,
				std::shared_ptr<i2p::client::BoostAsyncStream> httpStream, std::shared_ptr<Torrent> torrent,
				std::shared_ptr<boost::beast::http::request<boost::beast::http::string_body> > req, size_t trackerID);

			void ScheduleTrackerRequestsCheck ();
			void HandleTrackerRequestsCheckTimer (const boost::system::error_code& ecode);

			void ScheduleKeepAliveCheck ();
			void HandleKeepAliveCheckTimer (const boost::system::error_code& ecode);

			void ScheduleReconnectCheck ();
			void HandleReconnectCheckTimer (const boost::system::error_code& ecode);

			void ScheduleStatusUpdate ();
			void HandleTorrentsStatusUpdateTimer (const boost::system::error_code& ecode);

			void ConnectToPeer (std::shared_ptr<Torrent> torrent, const i2p::data::IdentHash& peer, PeerConnectionOrigin origin);
			size_t ConnectToPeers (std::shared_ptr<Torrent> torrent);
			size_t ConnectToPeers (std::shared_ptr<Torrent> torrent, size_t trackerID);
			void UpdatePeersPerPiece (std::shared_ptr<Torrent> torrent);

			void HandleRecvFromI2PRaw (uint16_t fromPort, uint16_t toPort, const uint8_t * buf, size_t len);
			void ConnectToDatagramTracker (size_t trackerID, std::string_view dest, uint16_t port);
			void HandleConnectResponse (const uint8_t * buf, size_t len);
			void HandleErrorResponse (const uint8_t * buf, size_t len);
			void HandleAnnounceResponse (const uint8_t * buf, size_t len);
			void SendAnnounceToDatagramTracker (size_t trackerID, uint64_t connectionID,
				std::shared_ptr<Torrent> torrent, std::string_view dest, uint16_t port,
				uint16_t fromPort, TrackerAnnounceEvent event);

			// torrents are verified one by one
			void QueueVerification (std::shared_ptr<Torrent> torrent, bool restart, bool isFinalCheck);
			std::shared_ptr<Verification> FindVerification (std::shared_ptr<Torrent> torrent) const; // m_VerificationMutex must be locked
			void StartNextVerification (); // m_VerificationMutex must be locked
			void RunVerification (std::shared_ptr<Verification> verification); // in disk I/O thread
			void PostVerificationComplete (std::shared_ptr<Verification> verification, bool success);
			void VerificationComplete (std::shared_ptr<Verification> verification, bool success);
			void ResetCompleteTorrent (std::shared_ptr<Verification> verification); // in disk I/O thread
			void CancelVerification (std::shared_ptr<Torrent> torrent);
			void StopVerification ();

		private:

			std::string m_Name, m_DHTFileName, m_PeerID; // 20 characters
			std::filesystem::path m_TorrentsDir;
			std::vector<TrackerInfo> m_Trackers;
			std::map<Torrent::InfoHash, std::shared_ptr<Torrent> > m_Torrents;
			std::map<int, std::weak_ptr<Torrent> > m_TorrentsByID;
			mutable std::mutex m_TorrentsMutex;
			boost::asio::steady_timer m_TrackerRequestsCheckTimer, m_KeepAliveCheckTimer,
				m_ReconnectCheckTimer, m_TorrentsStatusUpdateTimer;
			DiskIOService m_DiskIOService;
			std::unordered_map<uint32_t, std::tuple<size_t, uint16_t, std::weak_ptr<Torrent>, uint64_t > > m_DatragramTrackerTransactions;
			// transactionID->(trackerID, from_port, torrent, timestamp monotonic milliseconds)
			std::unique_ptr<TorrentsDHT> m_DHT;
			bool m_Web;
			// verifying
			mutable std::mutex m_VerificationMutex; // for everything below
			std::list<std::shared_ptr<Verification> > m_VerificationQueue;
			std::shared_ptr<Verification> m_CurrentVerification;
			bool m_IsVerificationStopped = false;
			std::future<void> m_VerifyingTorrent; // last member, because destructor waits for it
	};

}
}

#endif

#endif // NO_TORRENTS
