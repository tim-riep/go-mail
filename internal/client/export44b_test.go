package client

// ErrUnloggableHead is errUnloggableHead, for tests (task 44 package B):
// the error of a reader whose chain ends at a head epoch that can never
// be logged, for epoch 1 as for any other.
var ErrUnloggableHead = errUnloggableHead

// ErrUnloggableEpochOne is errUnloggableEpochOne, for tests (task 44
// Nacharbeit 44B2): the error of a reader whose chain ends at an
// unloggable epoch 1; it is ErrUnloggableHead as well.
var ErrUnloggableEpochOne = errUnloggableEpochOne
