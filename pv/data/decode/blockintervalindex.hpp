/*
 * This file is part of the PulseView project.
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

#ifndef PULSEVIEW_PV_DATA_DECODE_BLOCKINTERVALINDEX_HPP
#define PULSEVIEW_PV_DATA_DECODE_BLOCKINTERVALINDEX_HPP

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace pv {
namespace data {
namespace decode {

/**
 * Interval index over fixed-size sample blocks.
 *
 * Entry i represents the block of raw samples [i * B, (i + 1) * B) and the
 * interval [i * B, max_end(i)] spanned by all annotations starting inside
 * that block. Since block starts are implicit and monotonic, the index is an
 * augmented segment tree (interval tree) holding the maximum annotation end
 * per subtree. This allows finding all blocks with annotations overlapping a
 * sample range in O(k log n), including blocks far before the range whose
 * long annotations reach into it.
 */
class BlockIntervalIndex
{
public:
	void clear()
	{
		leaf_count_ = 0;
		size_ = 0;
		tree_.clear();
	}

	size_t size() const
	{
		return size_;
	}

	/// Grows the index so that it contains at least n (empty) entries.
	void resize(size_t n)
	{
		if (n <= size_)
			return;

		if (n > leaf_count_) {
			size_t new_leaf_count = std::max<size_t>(leaf_count_, 16);
			while (new_leaf_count < n)
				new_leaf_count *= 2;

			std::vector<uint64_t> new_tree(2 * new_leaf_count, 0);
			for (size_t i = 0; i < size_; i++)
				new_tree[new_leaf_count + i] = tree_[leaf_count_ + i];
			for (size_t i = new_leaf_count - 1; i > 0; i--)
				new_tree[i] = std::max(new_tree[2 * i], new_tree[2 * i + 1]);

			tree_.swap(new_tree);
			leaf_count_ = new_leaf_count;
		}

		size_ = n;
	}

	/// Records that entry i contains an annotation ending at end_sample.
	void extend(size_t i, uint64_t end_sample)
	{
		resize(i + 1);

		// Stored values are offset by one so that 0 denotes "no annotations"
		const uint64_t value = end_sample + 1;
		size_t node = leaf_count_ + i;
		while ((node > 0) && (tree_[node] < value)) {
			tree_[node] = value;
			node /= 2;
		}
	}

	bool empty_at(size_t i) const
	{
		return (i >= size_) || (tree_[leaf_count_ + i] == 0);
	}

	/// Returns the maximum annotation end of entry i. Only valid if !empty_at(i).
	uint64_t max_end(size_t i) const
	{
		return tree_[leaf_count_ + i] - 1;
	}

	/**
	 * Appends the indices of all non-empty entries i with
	 * first_index <= i <= last_index whose annotations reach up to or past
	 * min_end, in ascending order.
	 */
	void query(size_t first_index, size_t last_index, uint64_t min_end,
		std::vector<size_t> &dest) const
	{
		if ((size_ == 0) || (first_index >= size_) || (first_index > last_index))
			return;

		last_index = std::min(last_index, size_ - 1);
		query_node(1, 0, leaf_count_ - 1, first_index, last_index, min_end + 1, dest);
	}

	/// Same as above, starting at index 0
	void query(size_t last_index, uint64_t min_end, std::vector<size_t> &dest) const
	{
		query(0, last_index, min_end, dest);
	}

private:
	void query_node(size_t node, size_t node_first, size_t node_last,
		size_t first, size_t last, uint64_t min_value,
		std::vector<size_t> &dest) const
	{
		if ((node_first > last) || (node_last < first) || (tree_[node] < min_value))
			return;

		if (node_first == node_last) {
			dest.push_back(node_first);
			return;
		}

		const size_t mid = node_first + (node_last - node_first) / 2;
		query_node(2 * node, node_first, mid, first, last, min_value, dest);
		query_node(2 * node + 1, mid + 1, node_last, first, last, min_value, dest);
	}

	size_t leaf_count_ = 0;
	size_t size_ = 0;
	std::vector<uint64_t> tree_;  ///< 1-based heap layout, leaves at [leaf_count_, 2 * leaf_count_)
};

} // namespace decode
} // namespace data
} // namespace pv

#endif // PULSEVIEW_PV_DATA_DECODE_BLOCKINTERVALINDEX_HPP
