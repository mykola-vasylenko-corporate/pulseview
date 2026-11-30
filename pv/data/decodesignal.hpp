/*
 * This file is part of the PulseView project.
 *
 * Copyright (C) 2017 Soeren Apel <soeren@apelpie.net>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <http://www.gnu.org/licenses/>.
 */

#ifndef PULSEVIEW_PV_DATA_DECODESIGNAL_HPP
#define PULSEVIEW_PV_DATA_DECODESIGNAL_HPP

#include <atomic>
#include <deque>
#include <condition_variable>
#include <memory>
#include <set>
#include <thread>
#include <unordered_set>
#include <vector>

#include <QDebug>
#include <QSettings>
#include <QTimer>

#include <libsigrokdecode/libsigrokdecode.h>

#include <pv/data/decode/blockintervalindex.hpp>
#include <pv/data/decode/decoder.hpp>
#include <pv/data/decode/row.hpp>
#include <pv/data/decode/rowdata.hpp>
#include <pv/data/signalbase.hpp>
#include <pv/util.hpp>

using std::atomic;
using std::condition_variable;
using std::deque;
using std::map;
using std::mutex;
using std::vector;
using std::shared_ptr;
using std::unique_ptr;

using pv::data::decode::Annotation;
using pv::data::decode::BlockIntervalIndex;
using pv::data::decode::DecodeBinaryClassInfo;
using pv::data::decode::DecodeChannel;
using pv::data::decode::Decoder;
using pv::data::decode::Row;
using pv::data::decode::RowData;

namespace pv {
class Session;

namespace data {

class Logic;
class LogicSegment;
class SignalBase;
class SignalData;

struct DecodeBinaryDataChunk
{
	vector<uint8_t> data;
	uint64_t sample;   ///< Number of the sample where this data was provided by the PD
};

struct DecodeBinaryClass
{
	const Decoder* decoder;
	const DecodeBinaryClassInfo* info;
	deque<DecodeBinaryDataChunk> chunks;
};

/**
 * Persistent, compact summary of the annotations of one row within one block.
 * Used to render blocks whose annotations are not resident in memory.
 */
struct AnnotationRowSummary
{
	uint64_t count = 0;
	uint64_t min_start = 0;
	uint64_t max_end = 0;
	uint64_t class_mask = 0;  ///< Bit n set if class n is used (classes >= 63 share bit 63)
	uint32_t first_class = 0;
	bool class_uniform = true;
};

/**
 * Summary of non-resident annotations of a row, see DecodeSignal::get_annotation_summaries()
 */
struct AnnotationSummary
{
	uint64_t start_sample;
	uint64_t end_sample;
	uint64_t count;
	uint32_t ann_class_id;
	bool class_uniform;
};

/**
 * The decoded annotations of one block. Can be released and re-created by
 * re-decoding the block's raw samples at any time.
 */
struct AnnotationBlockData
{
	const Annotation* add(const Row* row, srd_proto_data *pdata);

	map<const Row*, RowData> rows;
	deque<const Annotation*> all_annotations;  ///< Sorted by start sample, then by length (descending)
	uint64_t count = 0;
	uint64_t checksum = 0;
};

/**
 * A block of AnnotationBlockSize raw samples. The metadata (counts, checksum,
 * per-row summaries) is created by the indexing decode pass and kept for the
 * lifetime of the segment, while the annotations themselves (data) are only
 * kept as long as some viewport needs them.
 */
struct AnnotationBlock
{
	enum State {
		Untouched,  ///< No annotation was reported for this block yet
		Resident,   ///< data holds all annotations of this block
		Released,   ///< data was never stored or has been released
		Loading     ///< Queued for or being re-decoded
	};

	State state = Untouched;
	uint64_t load_ticket = 0;  ///< Identifies the load job responsible while Loading
	uint64_t count = 0;
	uint64_t checksum = 0;
	vector<AnnotationRowSummary> row_summaries;  ///< Indexed by DecodeSegment::row_ordinals
	unique_ptr<AnnotationBlockData> data;

	bool is_loading(uint64_t ticket) const
	{
		return (state == Loading) && (load_ticket == ticket);
	}
};

struct DecodeSegment
{
	// Constructor is a no-op
	DecodeSegment() { };
	// Copy constructor is a no-op
	DecodeSegment(DecodeSegment&& ds) { (void)ds; qCritical() << "Empty DecodeSegment copy constructor called"; };

	pv::util::Timestamp start_time;
	double samplerate;
	int64_t samples_decoded_incl, samples_decoded_excl;
	vector<DecodeBinaryClass> binary_classes;

	map<const Row*, uint32_t> row_ordinals;  // Note: Row is the same for all segments
	map<const Row*, uint64_t> row_annotation_counts;
	deque<AnnotationBlock> blocks;
	BlockIntervalIndex block_index;
	std::set<size_t> resident_blocks;
	uint64_t annotation_count = 0;
	uint64_t resident_annotation_count = 0;
	uint64_t learned_preroll = 0;
	bool index_complete = false;  ///< True once the indexing decode pass has finished this segment
};

/**
 * Sample range of a segment that a consumer (e.g. a trace) currently displays.
 * Only annotations near registered viewports are kept in memory.
 */
struct DecodeViewport
{
	uint32_t segment_id;
	uint64_t start_sample;
	uint64_t end_sample;
	bool full;  ///< Keep all annotations of the segment regardless of the memory budget
};

class DecodeSignal : public SignalBase
{
	Q_OBJECT

private:
	static const double DecodeMargin;
	static const double DecodeThreshold;
	static const int64_t DecodeChunkLength;

public:
	/// Number of raw samples per annotation block, i.e. the unit of on-demand decoding
	static const uint64_t AnnotationBlockSize;
	/// Blocks within this many viewport widths around a viewport are loaded
	static const double ViewportLoadMargin;
	/// Blocks farther than this many viewport widths away from all viewports are released
	static const double ViewportKeepMargin;
	/// Max number of annotations kept per viewport; denser viewports are rendered from summaries
	static const uint64_t MaxResidentAnnotations;
	/// Max number of blocks re-decoded in one go
	static const size_t MaxBlocksPerLoadJob;

public:
	DecodeSignal(pv::Session &session);
	virtual ~DecodeSignal();

	/**
	 * Sets the name of the signal.
	 */
	virtual void set_name(QString name);

	/**
	 * Set the color of the signal.
	 */
	virtual void set_color(QColor color);

	bool is_decode_signal() const;
	const vector< shared_ptr<Decoder> >& decoder_stack() const;

	void stack_decoder(const srd_decoder *decoder, bool restart_decode=true);
	void remove_decoder(int index);
	bool toggle_decoder_visibility(int index);

	void reset_decode(bool shutting_down = false);
	void begin_decode();
	void pause_decode();
	void resume_decode();
	bool is_paused() const;

	const vector<decode::DecodeChannel> get_channels() const;
	void auto_assign_signals(const shared_ptr<Decoder> dec);
	void assign_signal(const uint16_t channel_id, shared_ptr<const SignalBase> signal);
	int get_assigned_signal_count() const;

	void update_output_signals();

	void set_initial_pin_state(const uint16_t channel_id, const int init_state);

	virtual double get_samplerate() const;
	const pv::util::Timestamp start_time() const;

	/**
	 * Returns the number of samples that can be worked on,
	 * i.e. the number of samples where samples are available
	 * for all connected channels.
	 */
	int64_t get_working_sample_count(uint32_t segment_id) const;

	/**
	 * Returns the number of processed samples. Newly generated annotations will
	 * have sample numbers greater than this.
	 *
	 * If include_processing is true, this number will include the ones being
	 * currently processed (in case the decoder stack is running). In this case,
	 * newly generated annotations will have sample numbers smaller than this.
	 */
	int64_t get_decoded_sample_count(uint32_t segment_id,
		bool include_processing) const;

	vector<Row*> get_rows(bool visible_only=false);
	vector<const Row*> get_rows(bool visible_only=false) const;

	uint64_t get_annotation_count(const Row* row, uint32_t segment_id) const;

	/**
	 * Registers the sample range a consumer is displaying. Annotations near
	 * all registered viewports are decoded on demand and kept in memory,
	 * all others are released. Must be called from the GUI thread.
	 * Annotation pointers obtained from this class remain valid until the
	 * next call to set_viewport(), set_full_viewport() or remove_viewport()
	 * or until the GUI thread returns to the event loop.
	 */
	void set_viewport(const void* consumer, uint32_t segment_id,
		uint64_t start_sample, uint64_t end_sample);

	/**
	 * Same as set_viewport() but keeps all annotations of the segment in
	 * memory, e.g. for list views of all annotations.
	 */
	void set_full_viewport(const void* consumer, uint32_t segment_id);

	void remove_viewport(const void* consumer);

	/**
	 * Synchronously decodes all non-resident annotations in the given range,
	 * e.g. for exporting. Must be called from the GUI thread. The annotations
	 * stay resident until the next viewport update.
	 */
	void load_annotations_blocking(uint32_t segment_id, uint64_t start_sample,
		uint64_t end_sample);

	/**
	 * Returns summaries for the annotations of a row that overlap the given
	 * range but are not resident in memory. Each summary covers one block.
	 */
	void get_annotation_summaries(vector<AnnotationSummary> &dest, const Row* row,
		uint32_t segment_id, uint64_t start_sample, uint64_t end_sample) const;

	/// Returns the number of annotations currently held in memory
	uint64_t get_resident_annotation_count(uint32_t segment_id) const;

	/**
	 * Extracts annotations from a single row into a vector.
	 * Note: The annotations may be unsorted and only annotations that fully
	 * fit into the sample range are considered.
	 */
	void get_annotation_subset(deque<const Annotation*> &dest, const Row* row,
		uint32_t segment_id, uint64_t start_sample, uint64_t end_sample) const;

	/**
	 * Extracts annotations from all rows into a vector.
	 * Note: The annotations may be unsorted and only annotations that fully
	 * fit into the sample range are considered.
	 */
	void get_annotation_subset(deque<const Annotation*> &dest, uint32_t segment_id,
		uint64_t start_sample, uint64_t end_sample) const;

	uint32_t get_binary_data_chunk_count(uint32_t segment_id,
		const Decoder* dec, uint32_t bin_class_id) const;
	void get_binary_data_chunk(uint32_t segment_id, const Decoder* dec,
		uint32_t bin_class_id, uint32_t chunk_id, const vector<uint8_t> **dest,
		uint64_t *size);
	void get_merged_binary_data_chunks_by_sample(uint32_t segment_id,
		const Decoder* dec, uint32_t bin_class_id,
		uint64_t start_sample, uint64_t end_sample,
		vector<uint8_t> *dest) const;
	void get_merged_binary_data_chunks_by_offset(uint32_t segment_id,
		const Decoder* dec, uint32_t bin_class_id,
		uint64_t start, uint64_t end,
		vector<uint8_t> *dest) const;
	const DecodeBinaryClass* get_binary_data_class(uint32_t segment_id,
		const Decoder* dec, uint32_t bin_class_id) const;

	/**
	 * Copies pointers to all resident annotations of a segment, sorted by
	 * start sample and length. Use set_full_viewport() to make all
	 * annotations resident.
	 */
	void get_all_annotations_by_segment(uint32_t segment_id,
		deque<const Annotation*> &dest) const;

	virtual void save_settings(QSettings &settings) const;

	virtual void restore_settings(QSettings &settings);

	/**
	 * Stops the on-demand re-decode worker and discards pending load jobs.
	 * Must be called before changing decoder options or channel assignments.
	 */
	void stop_redecode_thread();

private:
	bool all_input_segments_complete(uint32_t segment_id) const;
	uint32_t get_input_segment_count() const;
	double get_input_samplerate(uint32_t segment_id) const;

	Decoder* get_decoder_by_instance(const srd_decoder *const srd_dec);

	void update_channel_list();

	void commit_decoder_channels();

	void mux_logic_samples(uint32_t segment_id, const int64_t start, const int64_t end);
	void logic_mux_proc();

	void decode_data(const int64_t abs_start_samplenum, const int64_t sample_count,
		const shared_ptr<const LogicSegment> input_segment);
	void decode_proc();

	void start_srd_session();
	void terminate_srd_session();
	void stop_srd_session();

	void connect_input_notifiers();
	void disconnect_input_notifiers();

	void create_decode_segment();

	struct LoadJob {
		uint32_t segment_id;
		size_t first_block, last_block;
		uint64_t ticket;
	};
	struct RedecodeContext;

	void update_residency();
	void enqueue_load_jobs(const vector<LoadJob> &jobs);
	void start_redecode_thread();
	void redecode_proc();
	bool redecode_blocks(const LoadJob &job, bool blocking);
	bool run_redecode_session(RedecodeContext &ctx, uint64_t start_sample,
		uint64_t end_sample, bool send_eof, const atomic<bool> *interrupt);
	bool block_wanted_for_storage(uint32_t segment_id, size_t block) const;

	const Row* get_row_for_annotation(const srd_proto_data *pdata);
	static void redecode_annotation_callback(srd_proto_data *pdata, void *context);

	static void annotation_callback(srd_proto_data *pdata, void *decode_signal);
	static void binary_callback(srd_proto_data *pdata, void *decode_signal);
	static void logic_output_callback(srd_proto_data *pdata, void *decode_signal);

Q_SIGNALS:
	void decoder_stacked(void* decoder); ///< decoder is of type decode::Decoder*
	void decoder_removed(void* decoder); ///< decoder is of type decode::Decoder*
	void new_annotations(); // TODO Supply segment for which they belong to
	void new_binary_data(unsigned int segment_id, void* decoder, unsigned int bin_class_id);
	void decode_reset();
	void decode_finished();
	void channels_updated();
	void annotation_visibility_changed();

private Q_SLOTS:
	void on_capture_state_changed(int state);
	void on_data_cleared();
	void on_data_received();
	void on_input_segment_completed();

	void on_annotation_visibility_changed();
	void on_annotations_changed();
	void on_residency_timer();

private:
	pv::Session &session_;

	vector<decode::DecodeChannel> channels_;

	struct srd_session *srd_session_;

	shared_ptr<Logic> logic_mux_data_;
	uint32_t logic_mux_unit_size_;
	bool logic_mux_data_invalid_;

	vector< shared_ptr<Decoder> > stack_;
	bool stack_config_changed_;

	deque<DecodeSegment> segments_;
	uint32_t current_segment_id_;

	mutable mutex input_mutex_, output_mutex_, decode_pause_mutex_, logic_mux_mutex_;
	mutable condition_variable decode_input_cond_, decode_pause_cond_,
		logic_mux_cond_;

	std::thread decode_thread_, logic_mux_thread_;
	atomic<bool> decode_interrupt_, logic_mux_interrupt_;

	bool decode_paused_;

	map<const srd_decoder*, shared_ptr<Logic>> output_logic_;
	map<const srd_decoder*, vector<uint8_t>> output_logic_muxed_data_;
	vector< shared_ptr<SignalBase>> output_signals_;

	// On-demand decoding. viewports_, wanted_block_ranges_ and the block
	// states are protected by output_mutex_
	map<const void*, DecodeViewport> viewports_;
	vector<LoadJob> wanted_block_ranges_;  ///< Block ranges in which the indexing pass stores annotations
	std::set<uint32_t> full_segments_;     ///< Segments for which all annotations are wanted
	QTimer residency_timer_;

	mutex redecode_mutex_;
	condition_variable redecode_cond_;
	deque<LoadJob> redecode_queue_;
	std::thread redecode_thread_;
	atomic<bool> redecode_interrupt_;
	uint64_t next_load_ticket_;  ///< Protected by output_mutex_
};

} // namespace data
} // namespace pv

#endif // PULSEVIEW_PV_DATA_DECODESIGNAL_HPP
