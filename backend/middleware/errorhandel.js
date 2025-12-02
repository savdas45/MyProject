module.exports = (err, req, res, next) => {
  console.error("🔥 SERVER ERROR:", err.message);

  res.status(err.statusCode || 500).json({
    success: false,
    message: err.message || "Something went wrong",
  });
};
